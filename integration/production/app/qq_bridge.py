"""v0.4 private bridge: durable rich messages + internal long-poll outbox.

No public QQ control plane. Existing URLs and legacy text clients still work.
"""
from __future__ import annotations
import asyncio, hashlib, hmac, json, os, secrets, time
from dataclasses import dataclass
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import Response
from .qq_models import Inbound, Ack, Claim, Sticker, Profile
from .qq_media import MAX_UPLOAD
from .qq_chat import js,utc
from datetime import datetime

@dataclass(frozen=True)
class BridgeOptions:
    enabled: bool
    token: str
    chat_id: str
    sender_id: str
    @classmethod
    def load(cls,cfg):
        opts=cls(os.getenv('DOT4QQ_BRIDGE_ENABLED','0')=='1',os.getenv('DOT4QQ_BRIDGE_TOKEN',''),
                 os.getenv('DOT4QQ_QQ_CHAT_ID',''),os.getenv('DOT4QQ_QQ_OWNER_ID',''))
        if opts.enabled:
            if len(opts.token)<32 or opts.token in (cfg.mcp_token,cfg.admin_token,cfg.ingest_token):
                raise RuntimeError('Bridge token must be distinct and 32+ chars')
            if opts.chat_id=='demo-chat' or opts.chat_id not in cfg.chat_ids:
                raise RuntimeError('Dedicated authorized QQ chat required')
            if not opts.sender_id.isdecimal() or opts.sender_id not in cfg.sender_ids:
                raise RuntimeError('Authorized numeric QQ owner required')
        return opts


def register_qq_bridge(app,db,cfg):
    opts=BridgeOptions.load(cfg)
    if not opts.enabled:return
    chat=app.state.qq_chat
    perf=app.state.qq_performance
    codex = getattr(app.state, 'qq_codex', None)
    ssh_completion = getattr(app.state,'qq_ssh_completion',None)
    typing = None
    if os.getenv('DOT4QQ_TYPING_ENABLED', '0') == '1' and cfg.oauth_base_url:
        from .qq_typing import TurnTyping
        typing = TurnTyping(db, chat_id=opts.chat_id, sender_id=opts.sender_id,
            resource=cfg.oauth_base_url + '/mcp')
    app.state.qq_typing = typing
    def auth(header,admin=False):
        expected=cfg.admin_token if admin else opts.token
        supplied=header[7:] if header and header.startswith('Bearer ') else ''
        if not hmac.compare_digest(supplied,expected):raise HTTPException(401,'Unauthorized')
    with db.connect() as c:
        c.execute('''CREATE TABLE IF NOT EXISTS qq_bridge_claims (
            reply_id TEXT PRIMARY KEY REFERENCES outgoing(id) ON DELETE CASCADE,token_hash TEXT NOT NULL,
            claimed_at REAL NOT NULL,acked_at REAL,qq_message_id TEXT)''')

    @app.get('/bridge/health')
    def health(authorization: str|None=Header(default=None)):
        auth(authorization);return {'ok':True,'mode':'private-qq','chat_id':opts.chat_id,'version':'0.4.0-rc1'}

    @app.post('/bridge/journal/writing/{action}')
    async def journal_writing(action:str,request:Request,authorization:str|None=Header(default=None)):
        auth(authorization)
        if action not in ('request','draft','observation','configuration'):raise HTTPException(404,'Unknown journal action')
        raw=await request.body()
        if len(raw)>65536:raise HTTPException(413,'Journal request too large')
        from dot4qq_connect.common import Fault
        try:
            payload=json.loads(raw)
            return await asyncio.to_thread(app.state.qq_journal_writing.bridge,action,payload)
        except Fault as exc:raise HTTPException(exc.status,exc.code) from None
        except (ValueError,TypeError):raise HTTPException(400,'Invalid journal request') from None

    @app.get('/bridge/typing')
    def typing_status(request: Request, authorization: str|None=Header(default=None)):
        auth(authorization)
        if request.query_params:
            raise HTTPException(400, 'Typing target is fixed')
        if typing is None:
            return {'enabled':False,'chat_id':opts.chat_id,'active':False,
                'activity_id':None,'valid_for_seconds':0}
        return typing.snapshot()

    @app.post('/bridge/incoming')
    async def incoming(msg:Inbound,authorization: str|None=Header(default=None)):
        auth(authorization)
        try:row,created=await perf.run_io(chat.ingest,opts,msg)
        except ValueError as exc:raise HTTPException(400,str(exc)) from None
        return {'accepted':True,'created':created,'message_id':row['message_id'],'event_id':row['id'],'chat_id':opts.chat_id}

    def claim_one():
        with db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            if codex is not None:
                task_reply = codex.claim(c)
                if task_reply:return task_reply
            if ssh_completion is not None:
                task_reply=ssh_completion.claim(c)
                if task_reply:return task_reply
            if chat.turn_messages.enabled:chat.turn_messages.expire_pending(c)
            row=c.execute('''SELECT o.id,o.text,o.chat_id,o.created_at,i.message_id,q.segments,q.quote_id
                FROM outgoing o JOIN incoming i ON i.id=o.reply_to LEFT JOIN q4_outgoing q ON q.reply_id=o.id
                WHERE o.state='simulated' AND o.chat_id=? AND i.sender_id=?
                AND NOT EXISTS(SELECT 1 FROM q4_turn_messages m WHERE m.turn_id=q.turn_id
                               AND m.state IN ('queued','sending'))
                ORDER BY o.created_at,o.rowid LIMIT 1''',
                (opts.chat_id,opts.sender_id)).fetchone()
            cutoff=datetime.fromisoformat(row['created_at'].replace('Z','+00:00')).timestamp() if row else None
            update=chat.turn_messages.claim(c,before=cutoff)
            if update:return update
            if row is None:return None
            token=secrets.token_urlsafe(32)
            c.execute("UPDATE outgoing SET state='sending' WHERE id=?",(row['id'],))
            c.execute('INSERT INTO qq_bridge_claims(reply_id,token_hash,claimed_at) VALUES(?,?,?)',
                      (row['id'],hashlib.sha256(token.encode()).hexdigest(),time.time()))
            return {'reply_id':row['id'],'message_id':row['message_id'],'chat_id':row['chat_id'],
                'text':row['text'],'segments':json.loads(row['segments']) if row['segments'] else [{'type':'text','text':row['text']}],
                'quote_message_id':row['quote_id'],'claim_token':token}

    @app.post('/bridge/claim')
    async def claim(msg:Claim,authorization: str|None=Header(default=None)):
        auth(authorization)
        deadline=asyncio.get_running_loop().time()+msg.wait_seconds
        while True:
            chat.outgoing.clear()
            reply=await perf.run_io(claim_one)
            if reply:
                await perf.run_io(chat.emit,'bridge_claim',reply['reply_id']);return {'reply':reply}
            remaining=deadline-asyncio.get_running_loop().time()
            if remaining<=0:return {'reply':None}
            # Also perform periodic recovery checks, even if an in-process signal was lost.
            try:await asyncio.wait_for(chat.outgoing.wait(),timeout=min(5,remaining))
            except asyncio.TimeoutError:pass

    @app.post('/bridge/ack')
    def ack(msg:Ack,authorization: str|None=Header(default=None)):
        auth(authorization)
        with db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            if codex is not None:
                try:task_ack = codex.ack(c,msg)
                except ValueError as exc:raise HTTPException(409,str(exc)) from None
                if task_ack is not None:return task_ack
            if ssh_completion is not None:
                try:task_ack=ssh_completion.ack(c,msg)
                except ValueError as exc:raise HTTPException(409,str(exc)) from None
                if task_ack is not None:return task_ack
            try:updated=chat.turn_messages.ack(c,msg)
            except ValueError as exc:raise HTTPException(409,str(exc)) from None
            if updated is not None:return updated
            row=c.execute('''SELECT o.*,b.token_hash,b.qq_message_id FROM outgoing o
                JOIN qq_bridge_claims b ON b.reply_id=o.id WHERE o.id=? AND o.chat_id=?''',(msg.reply_id,opts.chat_id)).fetchone()
            if not row or not hmac.compare_digest(row['token_hash'],hashlib.sha256(msg.claim_token.encode()).hexdigest()):
                raise HTTPException(403,'Unknown claim')
            state='sent' if msg.delivered else 'needs_review'
            if row['state']!='sending':
                if row['state']!=state or (msg.qq_message_id and row['qq_message_id']!=msg.qq_message_id):
                    raise HTTPException(409,'Conflicting acknowledgement')
                return {'ok':True,'state':state,'replayed':True}
            c.execute('UPDATE outgoing SET state=? WHERE id=?',(state,msg.reply_id))
            c.execute('UPDATE qq_bridge_claims SET acked_at=?,qq_message_id=? WHERE reply_id=?',
                      (time.time(),msg.qq_message_id,msg.reply_id))
            if msg.delivered and msg.qq_message_id:
                rich=c.execute('SELECT segments FROM q4_outgoing WHERE reply_id=?',(msg.reply_id,)).fetchone()
                segments=rich[0] if rich else js([{'type':'text','text':row['text']}])
                c.execute('INSERT OR IGNORE INTO q4_native_cache VALUES(?,?,?,?,?,?)',
                    (opts.chat_id,msg.qq_message_id,'assistant',row['text'],segments,row['created_at']))
        chat.emit('qq_api_ack' if msg.delivered else 'qq_needs_review',msg.reply_id,qq_message_id=msg.qq_message_id)
        return {'ok':True,'state':state,'replayed':False}

    @app.get('/bridge/status')
    def status(authorization: str|None=Header(default=None)):
        auth(authorization)
        with db.connect() as c:
            counts=c.execute('SELECT state,COUNT(*) n FROM outgoing WHERE chat_id=? GROUP BY state',(opts.chat_id,)).fetchall()
            last=c.execute('''SELECT o.id,o.state,i.message_id,o.created_at,b.qq_message_id FROM outgoing o
                JOIN incoming i ON o.reply_to=i.id LEFT JOIN qq_bridge_claims b ON b.reply_id=o.id
                WHERE o.chat_id=? ORDER BY o.created_at DESC LIMIT 10''',(opts.chat_id,)).fetchall()
            updates=c.execute('SELECT state,COUNT(*) n FROM q4_turn_messages WHERE chat_id=? GROUP BY state',
                              (opts.chat_id,)).fetchall()
        return {'chat_id':opts.chat_id,'outbox_states':{r['state']:r['n'] for r in counts},
                'turn_message_states':{r['state']:r['n'] for r in updates},'recent_replies':[dict(r) for r in last]}

    @app.post('/bridge/media')
    async def upload(request:Request,authorization: str|None=Header(default=None)):
        auth(authorization)
        try:
            if int(request.headers.get('content-length','0'))>MAX_UPLOAD:raise HTTPException(413,'Media exceeds 10 MiB')
        except ValueError:raise HTTPException(400,'Invalid Content-Length') from None
        raw=bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw)>MAX_UPLOAD:raise HTTPException(413,'Media exceeds 10 MiB')
        try:info=await asyncio.to_thread(chat.media.put,opts.chat_id,bytes(raw))
        except ValueError as exc:raise HTTPException(400,str(exc)) from None
        return {k:info[k] for k in ('id','mime','bytes','width','height','animated')}

    @app.get('/bridge/media/{media_id}')
    async def media(media_id:str,authorization: str|None=Header(default=None)):
        auth(authorization)
        try:raw,mime,info=await asyncio.to_thread(chat.media.read,opts.chat_id,media_id)
        except ValueError:raise HTTPException(404,'Media unavailable') from None
        return Response(raw,media_type=mime,headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})

    @app.get('/bridge/message/{message_id}')
    def cached_message(message_id:str,authorization: str|None=Header(default=None)):
        auth(authorization)
        with db.connect() as c:return chat._get_message(c,opts.chat_id,message_id)

    @app.get('/admin/qq/profile')
    def profile_read(authorization: str|None=Header(default=None)):
        auth(authorization,True);return chat.profile(opts.chat_id).model_dump()
    @app.put('/admin/qq/profile')
    def profile_write(profile:Profile,authorization: str|None=Header(default=None)):
        auth(authorization,True);return chat.set_profile(opts.chat_id,profile.model_dump())
    @app.get('/admin/qq/performance')
    def performance(authorization: str|None=Header(default=None)):
        auth(authorization,True)
        return chat.perf(opts.chat_id)|{'server_tools':app.state.qq_performance.summary()}
    @app.get('/admin/qq/stickers')
    def stickers(authorization: str|None=Header(default=None)):
        auth(authorization,True);return {'stickers':chat.media.stickers(opts.chat_id)}
    @app.post('/admin/qq/stickers')
    def sticker_add(msg:Sticker,authorization: str|None=Header(default=None)):
        auth(authorization,True)
        try:return chat.media.add_sticker(opts.chat_id,msg)
        except ValueError as exc:raise HTTPException(400,str(exc)) from None
    @app.delete('/admin/qq/stickers/{sticker_id}')
    def sticker_delete(sticker_id:str,authorization: str|None=Header(default=None)):
        auth(authorization,True)
        with db.connect() as c:c.execute('DELETE FROM q4_stickers WHERE id=? AND chat_id=?',(sticker_id,opts.chat_id))
        return {'ok':True}
    @app.post('/admin/qq/media/gc')
    async def media_gc(authorization: str|None=Header(default=None)):
        auth(authorization,True)
        try:return await asyncio.to_thread(chat.media.gc)
        except ValueError as exc:raise HTTPException(400,str(exc)) from None
