# Dot4QQ-media-fix-v1
"""Dot4QQ v0.4: private rich-chat bridge, no LLM/API assistant is created.

Inbound immediate wake + durable spool; independent long-poll outbound worker.
Native QQ send result journal permits retrying ACK, never retrying ambiguous sends.
"""
from __future__ import annotations
import asyncio,json,os,sqlite3,time
from contextlib import contextmanager
from pathlib import Path
import aiohttp
from typing import Any
from dot4qq_gateway_host import load_host
from .qq_wire import PublicResolver,raw_segments,safe_raw,download_image,native_id,to_onebot,MAX_BYTES
import hashlib, traceback
from .qq_media_fix import (MediaInputError, safe_filename, image_file_extension, short_file_label, fetch_qq_image, prepare_upload_image, get_action_url, media_host, failure_code)
from urllib.parse import urlsplit
from .qq_text_files import import_text_file, text_file_supported
from .qq_text_exports import TextOutputWorker
from .qq_result_exports import ResultOutputWorker
from .qq_typing import TypingOutputWorker

host = load_host()
logger, filter = host.logger, host.event_filter
Context, Star = host.context, host.plugin


class Dot4QQBridge(Star):
    def __init__(self,context:Context):
        super().__init__(context)
        self.endpoint=os.getenv('DOT4QQ_BACKEND_URL','http://mcp:8000').rstrip('/')
        self.token=os.getenv('DOT4QQ_BRIDGE_TOKEN','')
        self.qq_owner=os.getenv('DOT4QQ_OWNER_QQ','');self.qq_bot=os.getenv('DOT4QQ_BOT_QQ','')
        self.chat_id=os.getenv('DOT4QQ_CHAT_ID','')
        self.artifacts_enabled = os.getenv('DOT4QQ_ARTIFACTS_ENABLED', '0') == '1'
        self.text_output_enabled = self.artifacts_enabled and os.getenv('DOT4QQ_TEXT_OUTPUT_ENABLED', '0') == '1'
        self._file_output = None
        self._result_output = None
        self._typing_output = None
        self.spool_path=Path(os.getenv('DOT4QQ_SPOOL_PATH',str(host.data_dir / 'qq/spool.sqlite3')))
        self.enabled=(len(self.token)>=32 and self.qq_owner.isdecimal() and self.qq_bot.isdecimal()
            and self.qq_owner!=self.qq_bot and self.chat_id==f'qq-private-{self.qq_owner}'
            and self.endpoint=='http://mcp:8000')
        self._task=None;self._send_guard=asyncio.Lock();self._in_wake=asyncio.Event()
        self._client=None;self._client_checked=0;self._media_session=None
        if not self.enabled:
            logger.error('[Dot4QQ] Disabled: invalid fixed-owner bridge configuration');return
        self.spool_path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        with self._db() as c:
            c.executescript('''CREATE TABLE IF NOT EXISTS inbound_spool (
                message_id TEXT PRIMARY KEY,text TEXT NOT NULL,created_at REAL NOT NULL,completed_at REAL);
                CREATE TABLE IF NOT EXISTS bridge_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS q4_send_journal (
                    reply_id TEXT PRIMARY KEY,claim_token TEXT NOT NULL,started_at REAL NOT NULL,
                    ack_json TEXT,acked INTEGER NOT NULL DEFAULT 0);
            ''')
            existing={r[1] for r in c.execute('PRAGMA table_info(inbound_spool)')}
            for name,definition in [('raw_json',"TEXT NOT NULL DEFAULT '[]'"),('prepared_json','TEXT'),
                                    ('attempts','INTEGER NOT NULL DEFAULT 0'),('next_at','REAL NOT NULL DEFAULT 0')]:
                if name not in existing:c.execute(f'ALTER TABLE inbound_spool ADD COLUMN {name} {definition}')
        self.spool_path.chmod(0o600)
        if self.text_output_enabled:
            try:
                self._file_output = TextOutputWorker(self)
                logger.info('[Dot4QQ] Text output worker ready')
            except (sqlite3.Error, OSError, ValueError) as exc:
                logger.warning('[Dot4QQ] File output disabled error=%s', type(exc).__name__)
        logger.info('[Dot4QQ] v0.4 private rich bridge loaded; no model provider required')
        if self.text_output_enabled and os.getenv('DOT4QQ_RESULT_OUTPUT_ENABLED','0') == '1':
            try:
                self._result_output = ResultOutputWorker(self)
                logger.info('[Dot4QQ] Result output worker ready')
            except (sqlite3.Error,OSError,ValueError) as exc:
                logger.warning('[Dot4QQ] Result output disabled error=%s',type(exc).__name__)
        if self.enabled and os.getenv('DOT4QQ_TYPING_ENABLED', '0') == '1':
            try:
                self._typing_output = TypingOutputWorker(self)
                logger.info('[Dot4QQ] Typing hint worker ready')
            except (sqlite3.Error, OSError, ValueError) as exc:
                logger.warning('[Dot4QQ] Typing hint disabled error=%s', type(exc).__name__)

    @contextmanager
    def _db(self):
        c=sqlite3.connect(str(self.spool_path),timeout=8);c.row_factory=sqlite3.Row
        try:
            with c: yield c
        finally:
            c.close()
    def _origin(self):
        with self._db() as c:r=c.execute("SELECT value FROM bridge_meta WHERE key='umo'").fetchone()
        return r[0] if r else None
    def _enqueue(self,msg_id,text,origin,raw=None):
        with self._db() as c:
            cur=c.execute('INSERT OR IGNORE INTO inbound_spool(message_id,text,created_at,raw_json) VALUES(?,?,?,?)',
                (msg_id,text,time.time(),json.dumps(raw or [],ensure_ascii=False)))
            c.execute("INSERT OR REPLACE INTO bridge_meta VALUES('umo',?)",(origin,))
        self._in_wake.set();return cur.rowcount==1
    async def _ensure_worker(self):
        if self.enabled and (self._task is None or self._task.done()):
            self._task=asyncio.create_task(self._worker(),name='dot4qq-bridge')
    @host.ready()
    async def on_loaded(self):await self._ensure_worker()
    @filter.event_message_type(filter.EventMessageType.PRIVATE_MESSAGE,priority=100)
    async def on_private(self,event:Any):
        if (not self.enabled or event.get_platform_name()!='aiocqhttp' or not event.is_private_chat()
            or str(event.get_self_id())!=self.qq_bot or str(event.get_sender_id())!=self.qq_owner):return
        raw_event = getattr(event.message_obj, 'raw_message', None)
        if isinstance(raw_event, dict) and raw_event.get('post_type') == 'notice':
            return  # private file notices are handled by the dedicated handler below.
        event.stop_event()
        mid=str(getattr(event.message_obj,'message_id','') or '').strip()
        if not mid or len(mid)>128:return
        raw=safe_raw(raw_segments(event))
        text=(event.message_str or '').strip()[:4000]
        if not raw and not text:return
        client=getattr(event,'bot',None)
        if client is not None:self._client=client
        created=self._enqueue(mid,text,event.unified_msg_origin,raw)
        if created:logger.info('[Dot4QQ] Private message queued (message_id=%s)',mid)
        await self._ensure_worker()

    @filter.event_message_type(filter.EventMessageType.ALL, priority=101)
    async def on_private_file_notice(self, event: Any):
        # Some OneBot implementations deliver a large PNG as an offline_file notice
        # rather than a message/image. Constrain to our one authorized private QQ.
        raw = getattr(event.message_obj, 'raw_message', None)
        if (not self.enabled or not isinstance(raw, dict)
                or raw.get('post_type') != 'notice'
                or raw.get('notice_type') not in ('offline_file', 'private_file')
                or not isinstance(raw.get('file'), dict)):
            return
        if (event.get_platform_name() != 'aiocqhttp' or not event.is_private_chat()
                or str(event.get_self_id()) != self.qq_bot
                or str(event.get_sender_id()) != self.qq_owner):
            return
        data = safe_raw(raw_segments(event))
        if not data or not any(s['type'] == 'file' for s in data):
            return
        # Stable event key protects against re-delivered notices and duplicate
        # handlers. Do NOT use an arbitrary filesystem path or filename as ID.
        key_data = json.dumps([
            self.qq_bot, self.qq_owner, raw.get('notice_type'),
            raw.get('time'), raw.get('file', {}).get('id'),
            raw.get('file', {}).get('file_id'), raw.get('file', {}).get('name')
        ], ensure_ascii=False, sort_keys=True)
        message_id = 'qqfile_' + hashlib.sha256(key_data.encode()).hexdigest()[:32]
        client = getattr(event, 'bot', None)
        if client is not None:
            self._client = client
        created = self._enqueue(message_id, '', event.unified_msg_origin, data)
        if created:
            logger.info('[Dot4QQ] Private file notice queued (message_id=%s)', message_id)
        event.stop_event()
        await self._ensure_worker()

    async def _json(self,session,method,path,payload=None):
        async with session.request(method,self.endpoint+path,json=payload,
            headers={'Authorization':'Bearer '+self.token},allow_redirects=False) as r:
            if r.status>=400:raise RuntimeError(f'bridge HTTP {r.status} at {path.split("?")[0]}')
            data=await r.json()
            if not isinstance(data,dict):raise RuntimeError('Invalid bridge response')
            return data

    async def _bot(self):
        if self._client is None:
            origin=self._origin()
            if not origin:return None
            platform_id=origin.split(':',1)[0]
            manager=getattr(self.context,'platform_manager',None)
            insts=manager.get_insts() if manager and hasattr(manager,'get_insts') else getattr(manager,'platform_insts',[])
            for p in insts:
                meta=p.meta()
                if meta.id==platform_id and meta.name=='aiocqhttp':
                    self._client=p.get_client();break
        if self._client is None:return None
        if time.monotonic()-self._client_checked>30:
            try:
                info=await asyncio.wait_for(self._client.call_action('get_login_info',self_id=self.qq_bot),timeout=5)
                info=info.get('data',info)
                if str(info.get('user_id'))!=self.qq_bot:return None
                self._client_checked=time.monotonic()
            except Exception:return None
        return self._client

    async def _normalize(self,session,row):
        if row['prepared_json']:return json.loads(row['prepared_json'])
        raw=json.loads(row['raw_json']);segments=[];quote=None;quoted=None;image_count=0;chars=0;text_file_count=0
        for seg in raw:
            typ=seg['type'];d=seg.get('data',{})
            if typ=='text':
                text=str(d.get('text',''))[:max(0,4000-chars)];chars+=len(text)
                if text.strip():segments.append({'type':'text','text':text})
            elif typ=='face' and str(d.get('id','')).isdecimal():
                segments.append({'type':'face','id':str(d['id'])[:5]})
            elif typ=='reply':quote=str(d.get('id',''))[:128]
            elif (typ == 'file' and self.artifacts_enabled and text_file_count < 4 and text_file_supported(
                    d.get('name') or d.get('file') or d.get('file_name') or '')):
                text_file_count += 1
                try:
                    segments.append(await import_text_file(self, session, row, d))
                except Exception as exc:
                    logger.warning('[Dot4QQ] Text file unavailable message_id=%s code=%s',
                                   row['message_id'], failure_code(exc))
                    segments.append({'type': 'unsupported', 'label': '文本文件获取失败，内容未提供'})
            elif typ in ('image', 'file') and image_count < 4:
                file_name = safe_filename(d.get('name') or d.get('file') or d.get('file_name') or '')
                if typ == 'file' and not image_file_extension(file_name):
                    # Current MCP media types only support images: report *metadata* to
                    # dot, never claim non-image file content was provided.
                    segments.append({'type': 'text', 'text': short_file_label(file_name)})
                    continue
                image_count += 1
                url = d.get('url') if isinstance(d.get('url'), str) else ''
                stage = 'resolve'
                response_status = None
                try:
                    if not url:
                        bot = await self._bot()
                        if bot is None:
                            raise MediaInputError('qq_client_unavailable')
                        if typ == 'file':
                            file_id = str(d.get('file_id') or '')
                            if not file_id:
                                raise MediaInputError('file_id_missing')
                            ret = await asyncio.wait_for(
                                bot.call_action('get_private_file_url', file_id=file_id,
                                                self_id=self.qq_bot), timeout=8)
                        else:
                            source_ref = str(d.get('file') or '')
                            if not source_ref or len(source_ref) > 256:
                                raise MediaInputError('image_url_missing')
                            ret = await asyncio.wait_for(
                                bot.call_action('get_image', file=source_ref,
                                                self_id=self.qq_bot), timeout=8)
                        url = get_action_url(ret)
                        if not url:
                            raise MediaInputError('qq_api_media_url_unavailable')
                    stage = 'download'
                    raw_image = await fetch_qq_image(self._media_session, url)
                    stage = 'validate_or_resize'
                    raw_image, compressed, image_format = await asyncio.to_thread(
                        prepare_upload_image, raw_image)
                    stage = 'upload'
                    async with session.post(
                        self.endpoint + '/bridge/media', data=raw_image,
                        headers={'Authorization': 'Bearer ' + self.token,
                                 'Content-Type': 'application/octet-stream'},
                        allow_redirects=False,
                    ) as response:
                        response_status = response.status
                        if response.status != 200:
                            raise MediaInputError('mcp_http_' + str(response.status))
                        stage = 'parse'
                        media = await response.json()
                    if not isinstance(media, dict) or not isinstance(media.get('id'), str):
                        raise MediaInputError('invalid_media_upload_response')
                    label = str(d.get('summary') or '')[:120] if typ == 'image' else short_file_label(file_name, image=True)
                    segments.append({'type': 'image', 'media_id': media['id'], 'label': label})
                    logger.info('[Dot4QQ] Image transferred message_id=%s source=%s '
                                'bytes=%s compressed=%s format=%s',
                                row['message_id'], typ, len(raw_image), compressed, image_format)
                except Exception as exc:
                    frames = traceback.extract_tb(exc.__traceback__)
                    last = frames[-1] if frames else None
                    origin = (os.path.basename(last.filename) + ':' + str(last.lineno)) if last else 'unknown'
                    logger.warning('[Dot4QQ] Image failure message_id=%s source=%s '
                                   'stage=%s host=%s http_status=%s code=%s origin=%s',
                                   row['message_id'], typ, stage, media_host(url),
                                   response_status, failure_code(exc), origin)
                    segments.append({'type': 'unsupported', 'label': '图片获取失败，不能假装已看图'})
            elif typ == 'file':
                segments.append({'type': 'text', 'text': short_file_label(
                    d.get('name') or d.get('file') or 'unnamed')})
            else:segments.append({'type':'unsupported','label':str(typ)[:60]})
        if not segments:segments=[{'type':'text','text':row['text']}] if row['text'].strip() else [{'type':'unsupported','label':'无法解析的消息'}]
        if quote and quote.lstrip('-').isdigit():
            # Cached quote first. Network lookup is triggered only by an actual owner message, never an arbitrary tool call.
            cached=await self._json(session,'GET','/bridge/message/'+quote)
            if not cached.get('found'):
                bot=await self._bot()
                if bot:
                    try:
                        data=await asyncio.wait_for(bot.call_action('get_msg',message_id=int(quote),self_id=self.qq_bot),5)
                        data=data.get('data',data)
                        if (data.get('message_type')=='private' and not data.get('group_id')
                            and str(data.get('sender',{}).get('user_id'))==self.qq_owner):
                            content=safe_raw(data.get('message',[])) if isinstance(data.get('message'),list) else []
                            qt=''.join(s['data'].get('text','') if s['type']=='text' else '[媒体]' for s in content)[:1600]
                            quoted={'message_id':quote,'sender_id':self.qq_owner,'message_type':'private','text':qt}
                    except Exception:pass  # Unknown quote is explicitly returned as not cached.
        else:quote=None
        payload={'message_id':row['message_id'],'text':row['text'][:4000],'segments':segments[:32],
                 'quote_id':quote,'quoted':quoted,'qq_received_at':float(row['created_at'])}
        with self._db() as c:c.execute('UPDATE inbound_spool SET prepared_json=? WHERE message_id=?',
                                       (json.dumps(payload,ensure_ascii=False),row['message_id']))
        return payload

    async def _flush_incoming(self,session):
        with self._db() as c:
            rows=c.execute('SELECT * FROM inbound_spool WHERE completed_at IS NULL ORDER BY created_at,message_id LIMIT 8').fetchall()
        for row in rows:
            if row['next_at']>time.time():break  # Do not overtake an older failed input.
            try:
                payload=await self._normalize(session,row)
                data=await self._json(session,'POST','/bridge/incoming',payload)
                if not data.get('accepted'):raise RuntimeError('Inbound not accepted')
                with self._db() as c:c.execute('UPDATE inbound_spool SET completed_at=?,raw_json=\'[]\',prepared_json=NULL WHERE message_id=?',(time.time(),row['message_id']))
                logger.info('[Dot4QQ] MCP accepted message_id=%s',row['message_id'])
            except asyncio.CancelledError:raise
            except Exception as exc:
                with self._db() as c:c.execute('UPDATE inbound_spool SET attempts=attempts+1,next_at=? WHERE message_id=?',
                    (time.time()+min(60,2**min(row['attempts'],6)),row['message_id']))
                logger.warning('[Dot4QQ] Inbound retry message_id=%s error=%s',row['message_id'],type(exc).__name__)
                break  # Preserve backlog order; outbound uses a separate worker.

    async def _retry_acks(self,session):
        with self._db() as c:rows=c.execute('SELECT reply_id,ack_json FROM q4_send_journal WHERE acked=0 AND ack_json IS NOT NULL').fetchall()
        for r in rows:
            result=await self._json(session,'POST','/bridge/ack',json.loads(r['ack_json']))
            if result.get('ok'):
                with self._db() as c:c.execute('UPDATE q4_send_journal SET acked=1 WHERE reply_id=?',(r['reply_id'],))

    async def _flush_outgoing(self,session,wait_seconds=0):
        bot=await self._bot()
        if bot is None:return
        async with self._send_guard:
            await self._retry_acks(session)
            data=await self._json(session,'POST','/bridge/claim',{'wait_seconds':wait_seconds})
            item=data.get('reply')
            if item is None:return
            if item.get('chat_id')!=self.chat_id:raise RuntimeError('Mismatched chat; claim retained for review')
            with self._db() as c:
                previous=c.execute('SELECT * FROM q4_send_journal WHERE reply_id=?',(item['reply_id'],)).fetchone()
                if previous:return  # Never call QQ send twice for an existing journal entry.
                c.execute('INSERT INTO q4_send_journal(reply_id,claim_token,started_at) VALUES(?,?,?)',
                          (item['reply_id'],item['claim_token'],time.time()))
            async def fetch(mid):
                if not str(mid).startswith('media_') or '/' in mid:raise ValueError('Invalid media ID')
                async with session.get(self.endpoint+'/bridge/media/'+mid,headers={'Authorization':'Bearer '+self.token},allow_redirects=False) as r:
                    if r.status!=200:raise ValueError('Outbound media unavailable')
                    out=bytearray()
                    async for chunk in r.content.iter_chunked(65536):
                        out.extend(chunk)
                        if len(out)>MAX_BYTES:raise ValueError('Media too large')
                    return bytes(out)
            qqid=None
            try:
                message=await to_onebot(item,fetch)
                response=await asyncio.wait_for(bot.call_action('send_private_msg',user_id=int(self.qq_owner),
                    message=message,self_id=self.qq_bot),timeout=20)
                qqid=native_id(response)
            except asyncio.CancelledError:raise  # Journal remains ambiguous; never blindly replay.
            except Exception as exc:
                logger.error('[Dot4QQ] QQ outcome requires review reply_id=%s error=%s',item['reply_id'],type(exc).__name__)
            ack={'reply_id':item['reply_id'],'claim_token':item['claim_token'],
                 'delivered':qqid is not None,'qq_message_id':qqid}
            with self._db() as c:c.execute('UPDATE q4_send_journal SET ack_json=? WHERE reply_id=?',
                                           (json.dumps(ack),item['reply_id']))
            await self._retry_acks(session)
            logger.info('[Dot4QQ] QQ API result reply_id=%s qq_message_id=%s state=%s',
                        item['reply_id'],qqid,'sent' if qqid is not None else 'needs_review')

    async def _in_loop(self,session):
        while True:
            self._in_wake.clear()
            try:await self._flush_incoming(session)
            except asyncio.CancelledError:raise
            except Exception as exc:logger.warning('[Dot4QQ] Incoming worker error=%s',type(exc).__name__)
            # Immediate notify for new work, one-second internal retry scan for persisted spool.
            try:await asyncio.wait_for(self._in_wake.wait(),1)
            except asyncio.TimeoutError:pass
    async def _out_loop(self,session):
        while True:
            try:
                if await self._bot() is None:await asyncio.sleep(2);continue
                await self._flush_outgoing(session,20)
            except asyncio.CancelledError:raise
            except Exception as exc:
                logger.warning('[Dot4QQ] Outgoing worker error=%s',type(exc).__name__);await asyncio.sleep(2)
    async def _worker(self):
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=35),trust_env=False) as session:
            connector=aiohttp.TCPConnector(resolver=PublicResolver(),use_dns_cache=False,limit=4)
            async with aiohttp.ClientSession(connector=connector,trust_env=False,
                        cookie_jar=aiohttp.DummyCookieJar()) as media:
                self._media_session=media
                tasks=[asyncio.create_task(self._in_loop(session)),asyncio.create_task(self._out_loop(session))]
                if self._file_output is not None: tasks.append(asyncio.create_task(self._file_output.run(session)))
                if self._result_output is not None: tasks.append(asyncio.create_task(self._result_output.run(session)))
                if self._typing_output is not None: tasks.append(asyncio.create_task(self._typing_output.run(session)))
                try:await asyncio.gather(*tasks)
                finally:
                    for t in tasks:t.cancel()
                    await asyncio.gather(*tasks,return_exceptions=True)
                    self._media_session=None
    async def terminate(self):
        if self._task:
            self._task.cancel()
            try:await self._task
            except asyncio.CancelledError:pass
        logger.info('[Dot4QQ] Bridge stopped; unresolved sends remain for review')
