"""Incremental chat engine for Dot4QQ. Base inbox/outbox/OAuth tables remain intact.

SQLite is authoritative; notifications only shorten latency. All writes are
bounded single-process transactions. Run uvicorn with --workers 1 as before.
"""
from __future__ import annotations
import asyncio, hashlib, json, os, secrets, sqlite3, threading, time
from datetime import datetime, timezone
from .qq_models import MODELS, Prepare, Commit, Profile
from .qq_media import MediaStore
from .qq_transport import trace


def utc(): return datetime.now(timezone.utc).isoformat().replace('+00:00','Z')
def js(value): return json.dumps(value,ensure_ascii=False,separators=(',',':'),sort_keys=True)
def plain(segments):
    return ''.join(s.get('text','') if s['type']=='text' else
        ('[QQ表情:'+s.get('id','')+']' if s['type']=='face' else
         '[图片]' if s['type']=='image' else '[表情包]' if s['type']=='sticker' else
         '[文本文件:'+s.get('label','')+']' if s['type']=='artifact' else
         '[未支持的消息:'+s.get('label','')+']') for s in segments)[:4000]

class ChatEngine:
    def __init__(self, db, cfg):
        self.db,self.cfg = db,cfg
        self.artifacts = None
        self.turn_guard = threading.RLock()
        self.wake=asyncio.Event();self.outgoing=asyncio.Event();self.loop=None
        self._legacy_add = db.add_incoming
        self._legacy_reply = db.reply
        with db.connect() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS q4_messages (
                    incoming_id TEXT PRIMARY KEY REFERENCES incoming(id) ON DELETE CASCADE,
                    segments TEXT NOT NULL, quote_id TEXT, qq_received_at REAL
                );
                CREATE TABLE IF NOT EXISTS q4_turns (
                    id TEXT PRIMARY KEY,chat_id TEXT NOT NULL,request_id TEXT NOT NULL,
                    principal TEXT NOT NULL,state TEXT NOT NULL,expires_at REAL NOT NULL,
                    prepared_at REAL NOT NULL,committed_at REAL,snapshot TEXT NOT NULL,
                    commit_hash TEXT,result TEXT,
                    UNIQUE(chat_id,principal,request_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS q4_one_open_turn ON q4_turns(chat_id) WHERE state='open';
                CREATE TABLE IF NOT EXISTS q4_turn_items (
                    turn_id TEXT NOT NULL REFERENCES q4_turns(id),incoming_id TEXT NOT NULL REFERENCES incoming(id),
                    PRIMARY KEY(turn_id,incoming_id)
                );
                CREATE TABLE IF NOT EXISTS q4_handled (
                    incoming_id TEXT PRIMARY KEY REFERENCES incoming(id),reply_id TEXT NOT NULL REFERENCES outgoing(id),
                    turn_id TEXT REFERENCES q4_turns(id)
                );
                CREATE TABLE IF NOT EXISTS q4_outgoing (
                    reply_id TEXT PRIMARY KEY REFERENCES outgoing(id),segments TEXT NOT NULL,
                    quote_id TEXT,turn_id TEXT REFERENCES q4_turns(id)
                );
                CREATE TABLE IF NOT EXISTS q4_profiles (chat_id TEXT PRIMARY KEY,profile TEXT NOT NULL,summary TEXT NOT NULL DEFAULT '');
                CREATE TABLE IF NOT EXISTS q4_native_cache (
                    chat_id TEXT NOT NULL,message_id TEXT NOT NULL,role TEXT NOT NULL,
                    text TEXT NOT NULL,segments TEXT NOT NULL,at TEXT NOT NULL,PRIMARY KEY(chat_id,message_id)
                );
                CREATE TABLE IF NOT EXISTS q4_trace (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,stage TEXT NOT NULL,ref TEXT NOT NULL,
                    at REAL NOT NULL,details TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS q4_trace_ref ON q4_trace(ref,stage,at);
                CREATE TABLE IF NOT EXISTS q4_wakeups (key TEXT PRIMARY KEY,created_at REAL NOT NULL);
            """)
        self.media=MediaStore(db)
        from .qq_turn_messages import TurnMessages
        self.turn_messages = TurnMessages(self, cfg)
        # Instance hooks preserve other callers (old tools / mock ingestion).
        db.add_incoming = self.add_legacy_incoming
        db.reply = self.legacy_reply
        db.pending = self.pending

    def bind_loop(self): self.loop=asyncio.get_running_loop()
    def notify(self, event):
        if self.loop is not None and not self.loop.is_closed(): self.loop.call_soon_threadsafe(event.set)
        else: event.set()
    def emit(self, stage, ref, **details):
        # This receives IDs/statuses/timings only, never chat/media/credentials.
        with self.db.connect() as c:
            c.execute('INSERT INTO q4_trace(stage,ref,at,details) VALUES(?,?,?,?)',
                      (stage,str(ref)[:128],time.time(),js(details)))
        trace(stage,ref=str(ref)[:128],**details)

    def profile(self, chat_id):
        with self.db.connect() as c: r=c.execute('SELECT profile FROM q4_profiles WHERE chat_id=?',(chat_id,)).fetchone()
        return Profile.model_validate_json(r[0]) if r else Profile()
    def set_profile(self, chat_id, payload):
        if chat_id not in self.cfg.chat_ids: raise ValueError('Unauthorized chat')
        p=Profile.model_validate(payload)
        with self.db.connect() as c:
            c.execute("INSERT INTO q4_profiles(chat_id,profile) VALUES(?,?) ON CONFLICT(chat_id) DO UPDATE SET profile=excluded.profile",
                      (chat_id,p.model_dump_json()))
        return p.model_dump()

    def add_legacy_incoming(self, **kwargs):
        row,created=self._legacy_add(**kwargs)
        if created:
            self.emit('mcp_ingest',row['id'],message_id=row['message_id'])
            self.notify(self.wake)
        return row,created

    def ingest(self, opts, msg):
        from .service import EVENT, MAX_EVENT_BYTES, dumps, canonical
        segments=[s.model_dump(exclude_defaults=True) for s in msg.segments]
        if not segments: segments=[{'type':'text','text':msg.text}]
        for seg in segments:
            if seg['type']=='image': self.media.info(opts.chat_id,seg['media_id'])
            if seg['type']=='artifact':
                from dot4qq_connect.common import Fault
                if self.artifacts is None: raise ValueError('Text artifacts disabled')
                try: self.artifacts.info(opts.chat_id,seg['artifact_id'],message_id=msg.message_id)
                except Fault as exc: raise ValueError(exc.code) from None
            if seg['type']=='sticker': raise ValueError('Inbound sticker must be image or unsupported marker')
        text=msg.text.strip() or plain(segments)
        if not text: text='[媒体消息]'
        now=time.time()
        qq_at=msg.qq_received_at
        if qq_at is not None and (not isinstance(qq_at,(float,int)) or abs(now-qq_at)>7*86400):
            qq_at=None
        with self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            old=c.execute('SELECT * FROM incoming WHERE chat_id=? AND sender_id=? AND message_id=?',
                (opts.chat_id,opts.sender_id,msg.message_id)).fetchone()
            if old: return dict(old),False
            iid='evt_'+secrets.token_hex(16); stamp=utc()
            c.execute('INSERT INTO incoming VALUES(?,?,?,?,?,?)',
                      (iid,msg.message_id,opts.chat_id,opts.sender_id,text,stamp))
            c.execute('INSERT INTO q4_messages VALUES(?,?,?,?)',(iid,js(segments),msg.quote_id,qq_at))
            for s in segments:
                if s['type']=='image': c.execute('INSERT OR IGNORE INTO q4_media_refs VALUES(?,?)',(s['media_id'],iid))
            c.execute('INSERT OR IGNORE INTO q4_native_cache VALUES(?,?,?,?,?,?)',
                (opts.chat_id,msg.message_id,'user',text,js(segments),stamp))
            # Only owner-authored private quote snapshots may enter from plugin.
            q=msg.quoted
            if q and msg.quote_id and (q.get('message_id')==msg.quote_id and
                    str(q.get('sender_id'))==opts.sender_id and q.get('message_type')=='private' and not q.get('group_id')):
                qtext=str(q.get('text',''))[:1600]
                c.execute('INSERT OR IGNORE INTO q4_native_cache VALUES(?,?,?,?,?,?)',
                    (opts.chat_id,msg.quote_id,'user',qtext,js([{'type':'text','text':qtext}]),str(q.get('at',''))[:64]))
            data={'chat_id':opts.chat_id,'sender_id':opts.sender_id,'message_id':msg.message_id,
                  'text':text,'received_at':stamp}
            body=dumps({'eventId':iid,'name':EVENT,'timestamp':stamp,'data':data,'cursor':None})
            if len(body)>MAX_EVENT_BYTES: raise ValueError('Event too large')
            for sub in c.execute('SELECT id FROM subscriptions WHERE name=? AND arguments=? AND expires_at>?',
                               (EVENT,canonical({'chat_id':opts.chat_id}),now)).fetchall():
                c.execute('INSERT INTO deliveries(subscription_id,event_id,body) VALUES(?,?,?)',
                          (sub['id'],iid,body.decode()))
            row=dict(c.execute('SELECT * FROM incoming WHERE id=?',(iid,)).fetchone())
        self.emit('mcp_ingest',iid,message_id=msg.message_id,qq_received_at=qq_at)
        self.notify(self.wake)
        return row,True

    def _pending_rows(self,c,chat_id,limit=20):
        return c.execute('''SELECT i.*,m.segments,m.quote_id,m.qq_received_at FROM incoming i
            LEFT JOIN outgoing o ON o.reply_to=i.id LEFT JOIN q4_handled h ON h.incoming_id=i.id
            LEFT JOIN q4_messages m ON m.incoming_id=i.id
            WHERE i.chat_id=? AND o.id IS NULL AND h.incoming_id IS NULL
            ORDER BY i.received_at,i.rowid LIMIT ?''',(chat_id,limit)).fetchall()
    def pending(self,chat_id,limit):
        with self.db.connect() as c: rows=self._pending_rows(c,chat_id,limit)
        return [{k:r[k] for k in ('message_id','chat_id','sender_id','text','received_at')} for r in rows]

    def _get_message(self,c,chat_id,message_id):
        r=c.execute('SELECT * FROM q4_native_cache WHERE chat_id=? AND message_id=?',(chat_id,message_id)).fetchone()
        if r: return {**dict(r),'segments':json.loads(r['segments']),'found':True,'native_qq_message_id':message_id}
        r=c.execute('SELECT text,received_at FROM incoming WHERE chat_id=? AND message_id=?',(chat_id,message_id)).fetchone()
        if r:return {'found':True,'role':'user','message_id':message_id,'text':r['text'],'at':r['received_at']}
        # Before upgrade, ack may have captured a native ID. Never treat reply_x as native.
        table=c.execute("SELECT 1 FROM sqlite_master WHERE name='qq_bridge_claims'").fetchone()
        if table:
            r=c.execute('''SELECT o.text,o.created_at FROM outgoing o JOIN qq_bridge_claims b ON b.reply_id=o.id
                WHERE o.chat_id=? AND b.qq_message_id=?''',(chat_id,message_id)).fetchone()
            if r:return {'found':True,'role':'assistant','message_id':message_id,'text':r['text'],'at':r['created_at']}
        return {'found':False,'message_id':message_id,'reason':'not_cached_in_this_chat'}

    def _short_history(self,c,chat_id,pending_ids,p):
        if p.history_messages==0 or p.history_chars==0:return []
        has_tasks = c.execute("SELECT 1 FROM sqlite_master WHERE name='q4_codex_messages'").fetchone() is not None
        task_history = ''' UNION ALL SELECT 'assistant',i.message_id,m.text,
                strftime('%Y-%m-%dT%H:%M:%fZ',m.created_at,'unixepoch'),m.reply_id
            FROM q4_codex_messages m JOIN q4_codex_jobs j ON j.id=m.job_id
            JOIN incoming i ON i.id=j.source_id WHERE j.chat_id=? AND m.state='sent' ''' if has_tasks else ''
        rows=c.execute('''SELECT role,message_id,text,at,reply_id FROM (
            SELECT 'user' AS role,message_id,text,received_at AS at,NULL AS reply_id FROM incoming WHERE chat_id=?
            UNION ALL SELECT 'assistant',i.message_id,o.text,o.created_at,o.id
            FROM outgoing o JOIN incoming i ON i.id=o.reply_to WHERE o.chat_id=?
            UNION ALL SELECT 'assistant',i.message_id,m.text,
                strftime('%Y-%m-%dT%H:%M:%fZ',m.created_at,'unixepoch'),m.reply_id
            FROM q4_turn_messages m JOIN incoming i ON i.id=m.source_id WHERE m.chat_id=? AND m.state='sent'
            ''' + task_history + ') ORDER BY at DESC LIMIT ?',
            (chat_id,chat_id,chat_id,*((chat_id,) if has_tasks else ()),p.history_messages+len(pending_ids))).fetchall()
        used=0;hist=[]
        for r in rows:
            if r['role']=='user' and r['message_id'] in pending_ids:continue
            if len(hist)>=p.history_messages or used>=p.history_chars:break
            text=r['text'][:p.history_chars-used];used+=len(text)
            item={'role':r['role'],'message_id':r['message_id'],'text':text,'at':r['at']}
            if r['reply_id']:
                rr=c.execute("SELECT qq_message_id FROM qq_bridge_claims WHERE reply_id=?",(r['reply_id'],)).fetchone() if c.execute("SELECT 1 FROM sqlite_master WHERE name='qq_bridge_claims'").fetchone() else None
                if rr is None:rr=c.execute('SELECT qq_message_id FROM q4_turn_messages WHERE reply_id=?',
                                          (r['reply_id'],)).fetchone()
                if rr is None and has_tasks:rr=c.execute('SELECT qq_message_id FROM q4_codex_messages WHERE reply_id=?',
                                                        (r['reply_id'],)).fetchone()
                item['native_qq_message_id']=rr['qq_message_id'] if rr else None
            else:item['native_qq_message_id']=r['message_id'] if chat_id.startswith('qq-private-') else None
            hist.append(item)
        return hist[::-1]

    def prepare(self, arg, principal):
        p=self.profile(arg.chat_id);now=time.time()
        with self.turn_guard, self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            c.execute("UPDATE q4_turns SET state='expired' WHERE state='open' AND expires_at<=?",(now,))
            old=c.execute('SELECT * FROM q4_turns WHERE chat_id=? AND principal=? AND request_id=?',
                          (arg.chat_id,principal,arg.request_id)).fetchone()
            if old:
                if old['state']=='committed':return {'status':'committed','turn_id':old['id'],**json.loads(old['result'])}
                if old['state']=='expired':return {'status':'expired','turn_id':old['id'],'action':'use_a_new_request_id'}
                return json.loads(old['snapshot'])
            busy=c.execute("SELECT expires_at FROM q4_turns WHERE chat_id=? AND state='open'",(arg.chat_id,)).fetchone()
            if busy:return {'status':'busy','retry_after_seconds':max(1,int(busy[0]-now)),
                           'action':'stop_this_task_do_not_poll; completion/lease recovery emits a follow-up event if needed'}
            rows=self._pending_rows(c,arg.chat_id,21)
            if not rows:return {'status':'empty'}
            chosen=[];chars=0
            for r in rows:
                if len(chosen)>=p.pending_messages or (chosen and chars+len(r['text'])>p.pending_chars):break
                chosen.append(r);chars+=len(r['text'])
            messages=[]
            for r in chosen:
                seg=json.loads(r['segments']) if r['segments'] else [{'type':'text','text':r['text']}]
                item={k:r[k] for k in ('message_id','text','received_at')}
                item.update(event_id=r['id'],segments=seg)
                if r['quote_id']:
                    item['quote']=self._get_message(c,arg.chat_id,r['quote_id'])
                    if 'text' in item['quote']:item['quote']['text']=item['quote']['text'][:1600]
                messages.append(item)
            summary=c.execute('SELECT summary FROM q4_profiles WHERE chat_id=?',(arg.chat_id,)).fetchone()
            tid='turn_'+secrets.token_hex(16)
            snapshot={'status':'ready','turn_id':tid,'request_id':arg.request_id,'chat_id':arg.chat_id,
                'lease_expires_at':now+p.lease_seconds,'messages':messages,
                'history':self._short_history(c,arg.chat_id,{r['message_id'] for r in chosen},p),
                'topic_summary':summary[0] if summary and p.include_summary else '',
                'tone':p.tone,'more_pending':len(rows)>len(chosen),
                'sticker_catalog':self.media.stickers(arg.chat_id)[:12],
                'sticker_catalog_more':len(self.media.stickers(arg.chat_id))>12}
            c.execute('INSERT INTO q4_turns VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                (tid,arg.chat_id,arg.request_id,principal,'open',now+p.lease_seconds,now,None,js(snapshot),None,None))
            # Explicit columns avoid accidental schema expansion assumptions.
            for r in chosen:c.execute('INSERT INTO q4_turn_items VALUES(?,?)',(tid,r['id']))
        self.emit('turn_prepared',tid,request_id=arg.request_id,message_ids=[r['message_id'] for r in chosen])
        return snapshot

    def _validate_output(self,c,chat_id,segments,quote_id):
        cleaned=[]
        for s in segments:
            d=s.model_dump(exclude_defaults=True)
            if s.type=='image':self.media.info(chat_id,s.media_id)
            if s.type=='sticker':
                r=c.execute('SELECT media_id FROM q4_stickers WHERE id=? AND chat_id=?',(s.id,chat_id)).fetchone()
                if not r:raise ValueError('Unknown sticker in this chat')
                d={'type':'image','media_id':r[0],'sticker_id':s.id}
            cleaned.append(d)
        if quote_id and not self._get_message(c,chat_id,quote_id)['found']:
            raise ValueError('Quote must reference a cached message in the same private chat')
        if quote_id and (quote_id.startswith(('reply_','local-')) or len(quote_id)>32):
            raise ValueError('Quote must use native QQ message ID')
        return cleaned

    def commit(self,arg,principal):
        fingerprint=hashlib.sha256(js(arg.model_dump()).encode()).hexdigest()
        with self.turn_guard, self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            t=c.execute('SELECT * FROM q4_turns WHERE id=? AND chat_id=? AND principal=?',
                        (arg.turn_id,arg.chat_id,principal)).fetchone()
            if not t:raise ValueError('Unknown turn for this chat/principal')
            if t['state']=='committed':
                if t['commit_hash']!=fingerprint:raise ValueError('Turn already committed with different content')
                return {**json.loads(t['result']),'replayed':True}
            if t['state']!='open' or t['expires_at']<=time.time():raise ValueError('Turn lease expired; prepare a fresh snapshot')
            items=c.execute('SELECT i.* FROM incoming i JOIN q4_turn_items x ON x.incoming_id=i.id WHERE x.turn_id=? ORDER BY i.received_at,i.rowid',(arg.turn_id,)).fetchall()
            for r in items:
                if c.execute('SELECT 1 FROM outgoing WHERE reply_to=?',(r['id'],)).fetchone() or c.execute('SELECT 1 FROM q4_handled WHERE incoming_id=?',(r['id'],)).fetchone():
                    raise ValueError('A message in this turn was already handled; refusing duplicate')
            segments=self._validate_output(c,arg.chat_id,arg.segments,arg.quote_message_id)
            text=plain(segments)
            if not text:raise ValueError('Empty reply')
            rid='reply_'+secrets.token_hex(16)
            # One actual outgoing row linked to the newest input; handled relation covers the batch.
            c.execute('INSERT INTO outgoing(id,reply_to,chat_id,text,created_at) VALUES(?,?,?,?,?)',
                (rid,items[-1]['id'],arg.chat_id,text,utc()))
            c.execute('INSERT INTO q4_outgoing VALUES(?,?,?,?)',(rid,js(segments),arg.quote_message_id,arg.turn_id))
            for s in segments:
                if s['type']=='image':c.execute('INSERT OR IGNORE INTO q4_media_sends VALUES(?,?)',(s['media_id'],rid))
            for r in items:c.execute('INSERT INTO q4_handled VALUES(?,?,?)',(r['id'],rid,arg.turn_id))
            result={'reply_id':rid,'turn_id':arg.turn_id,'created':True,'state':'simulated',
                    'delivery':'queued_not_yet_confirmed_by_QQ','handled_message_ids':[r['message_id'] for r in items]}
            c.execute("UPDATE q4_turns SET state='committed',committed_at=?,commit_hash=?,result=? WHERE id=?",
                (time.time(),fingerprint,js(result),arg.turn_id))
            if arg.summary is not None:
                c.execute("INSERT INTO q4_profiles(chat_id,profile,summary) VALUES(?,?,?) ON CONFLICT(chat_id) DO UPDATE SET summary=excluded.summary",
                          (arg.chat_id,Profile().model_dump_json(),arg.summary))
        self.emit('reply_committed',rid,turn_id=arg.turn_id,message_ids=result['handled_message_ids'])
        self.notify(self.outgoing)
        self.nudge_pending(arg.chat_id,'after-'+arg.turn_id)
        return result

    def legacy_reply(self,chat_id,message_id,text):
        # Guard against mixing legacy writes with an active new turn.
        with self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            r=c.execute('SELECT id FROM incoming WHERE chat_id=? AND message_id=?',(chat_id,message_id)).fetchone()
            if not r:raise ValueError('Unknown inbound message')
            old=c.execute('SELECT o.* FROM q4_handled h JOIN outgoing o ON o.id=h.reply_id WHERE h.incoming_id=?',(r[0],)).fetchone()
            if old:return {'reply_id':old['id'],'message_id':message_id,'chat_id':chat_id,'text':old['text'],'created':False,'state':old['state']}
            lease=c.execute("SELECT 1 FROM q4_turn_items x JOIN q4_turns t ON t.id=x.turn_id WHERE x.incoming_id=? AND t.state='open' AND t.expires_at>?",(r[0],time.time())).fetchone()
            if lease:raise ValueError('Message is leased: use commit_qq_turn, not legacy send_qq_reply')
            rid='reply_'+secrets.token_hex(16)
            cur=c.execute('INSERT OR IGNORE INTO outgoing(id,reply_to,chat_id,text,created_at) VALUES(?,?,?,?,?)',(rid,r[0],chat_id,text,utc()))
            created=cur.rowcount==1
            o=c.execute('SELECT * FROM outgoing WHERE reply_to=?',(r[0],)).fetchone()
        if created:
            self.emit('reply_committed',o['id'],legacy=True,message_ids=[message_id]);self.notify(self.outgoing)
        return {'reply_id':o['id'],'message_id':message_id,'chat_id':chat_id,'text':o['text'],'created':created,'state':o['state']}

    def nudge_pending(self,chat_id,key):
        from .service import canonical,EVENT
        with self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            rows=self._pending_rows(c,chat_id,1)
            if not rows:return
            if c.execute('SELECT 1 FROM q4_wakeups WHERE key=?',(key,)).fetchone():return
            # At most two expiry-recovery notifications per input in this release.
            row=rows[0]
            if key.startswith('expired-'):
                n=c.execute("SELECT COUNT(*) FROM q4_wakeups WHERE key LIKE ?",('expired-'+row['id']+'-%',)).fetchone()[0]
                if n>=2:return
                key='expired-'+row['id']+'-'+key.removeprefix('expired-')
            c.execute('INSERT OR IGNORE INTO q4_wakeups VALUES(?,?)',(key,time.time()))
            event_id='evt_continue_'+hashlib.sha256(key.encode()).hexdigest()[:24]
            data={k:row[k] for k in ('chat_id','sender_id','message_id','text','received_at')}
            body=js({'eventId':event_id,'name':EVENT,'timestamp':utc(),'data':data,'cursor':None})
            for sub in c.execute('SELECT id FROM subscriptions WHERE name=? AND arguments=? AND expires_at>?',
                                 (EVENT,canonical({'chat_id':chat_id}),time.time())).fetchall():
                c.execute('INSERT OR IGNORE INTO deliveries(subscription_id,event_id,body) VALUES(?,?,?)',(sub[0],event_id,body))
        self.notify(self.wake)

    def maintenance(self):
        with self.turn_guard, self.db.connect() as c:
            rows=c.execute("SELECT id,chat_id FROM q4_turns WHERE state='open' AND expires_at<=?",(time.time(),)).fetchall()
            c.execute("UPDATE q4_turns SET state='expired' WHERE state='open' AND expires_at<=?",(time.time(),))
            # Bound performance log growth; never delete user messages/subscriptions.
            c.execute('DELETE FROM q4_trace WHERE at<?',(time.time()-14*86400,))
        for r in rows:self.nudge_pending(r['chat_id'],'expired-'+r['id'])

    def tool(self,name,args,principal,*,bearer=None):
        arg=MODELS[name].model_validate(args)
        if arg.chat_id not in self.cfg.chat_ids:raise ValueError('Unknown or unauthorized chat_id')
        blocks=[]
        if name=='prepare_qq_turn':
            data=self.prepare(arg,principal)
            if data.get('status')=='ready':
                max_images=self.profile(arg.chat_id).inline_images;seen=set()
                for message in data['messages']:
                    for seg in message['segments']:
                        mid=seg.get('media_id')
                        if mid and mid not in seen and len(seen)<max_images:
                            try: blocks.extend(self.media.blocks(arg.chat_id,mid));seen.add(mid)
                            except ValueError: blocks.append({'type':'text','text':js({'media_id':mid,'available':False})})
                data={**data,'image_previews_included':list(seen)}
        elif name=='commit_qq_turn':data=self.commit(arg,principal)
        elif name=='send_qq_turn_message':data=self.turn_messages.send(arg,principal,bearer)
        elif name=='renew_qq_turn':data=self.turn_messages.renew(arg,principal,bearer)
        elif name=='get_qq_turn_status':
            with self.db.connect() as c:
                r=c.execute('SELECT id,state,expires_at,result FROM q4_turns WHERE chat_id=? AND principal=? AND request_id=?',(arg.chat_id,principal,arg.request_id)).fetchone()
                data=dict(r) if r else {'state':'not_found'}
                if r:
                    data['messages']=self.turn_messages.status(c,r['id'])
                    final=c.execute('''SELECT o.id AS reply_id,o.state,b.qq_message_id FROM q4_outgoing q
                        JOIN outgoing o ON o.id=q.reply_id LEFT JOIN qq_bridge_claims b ON b.reply_id=o.id
                        WHERE q.turn_id=?''',(r['id'],)).fetchone() if c.execute("SELECT 1 FROM sqlite_master WHERE name='qq_bridge_claims'").fetchone() else None
                    data['final_delivery']=dict(final) if final else None
                    if data['state']=='open' and data['expires_at']<=time.time():data['state']='expired'
            if data.get('result'):data['result']=json.loads(data['result'])
        elif name=='read_qq_media':
            blocks=self.media.blocks(arg.chat_id,arg.media_id);data={'media_id':arg.media_id,'available':True}
        elif name=='find_qq_stickers':
            query=arg.query.casefold()
            catalog=self.media.stickers(arg.chat_id)
            data={'stickers':[x for x in catalog if not query or query in (x['label']+' '+' '.join(x['tags'])).casefold()][:12]}
        elif name=='get_qq_message':
            with self.db.connect() as c:data=self._get_message(c,arg.chat_id,arg.message_id)
        else:raise ValueError('Unknown chat tool')
        return {'resultType':'complete','structuredContent':data,
                'content':[{'type':'text','text':js(data)}]+blocks}

    def perf(self,chat_id,limit=20):
        with self.db.connect() as c:
            rows=c.execute('''SELECT i.*,m.qq_received_at,h.reply_id AS handled_reply FROM incoming i
                LEFT JOIN q4_messages m ON m.incoming_id=i.id LEFT JOIN q4_handled h ON h.incoming_id=i.id
                WHERE i.chat_id=? ORDER BY i.received_at DESC LIMIT ?''',(chat_id,limit)).fetchall()
            result=[]
            for r in rows:
                ingest=datetime.fromisoformat(r['received_at'].replace('Z','+00:00')).timestamp()
                reply=c.execute('SELECT id,created_at,state FROM outgoing WHERE id=? OR reply_to=? LIMIT 1',(r['handled_reply'],r['id'])).fetchone()
                tr=c.execute("SELECT at FROM q4_trace WHERE ref=? AND stage='webhook_accepted' ORDER BY at LIMIT 1",(r['id'],)).fetchone()
                turn=c.execute('SELECT t.* FROM q4_turns t JOIN q4_turn_items x ON x.turn_id=t.id WHERE x.incoming_id=? AND t.state=\'committed\' ORDER BY t.prepared_at LIMIT 1',(r['id'],)).fetchone()
                ack=c.execute('SELECT acked_at,qq_message_id FROM qq_bridge_claims WHERE reply_id=?',(reply['id'],)).fetchone() if reply else None
                committed=datetime.fromisoformat(reply['created_at'].replace('Z','+00:00')).timestamp() if reply else None
                def delta(a,b):return round((b-a)*1000,1) if a is not None and b is not None else None
                result.append({'message_id':r['message_id'],'event_id':r['id'],
                    'reply_id':reply['id'] if reply else None,'state':reply['state'] if reply else 'pending',
                    'qq_to_ingest_ms':delta(r['qq_received_at'],ingest),'ingest_to_webhook_ms':delta(ingest,tr['at'] if tr else None),
                    'webhook_to_prepare_ms':delta(tr['at'] if tr else None,turn['prepared_at'] if turn else None),
                    'prepare_to_commit_ms':delta(turn['prepared_at'] if turn else None,committed),
                    'commit_to_qq_ack_ms':delta(committed,ack['acked_at'] if ack else None),
                    'total_to_qq_api_ack_ms':delta(r['qq_received_at'] or ingest,ack['acked_at'] if ack else None),
                    'qq_message_id':ack['qq_message_id'] if ack else None})
        return {'chat_id':chat_id,'measurements':result,'note':'QQ API ack is not human receipt. Null means unobserved; do not infer task start.'}
