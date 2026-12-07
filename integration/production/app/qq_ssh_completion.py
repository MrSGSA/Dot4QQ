"""Source-bound terminal events and original-Dot replies after a QQ turn closes.

No new inbox messages, model calls, automatic summaries or execution retries.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone

from dot4qq_connect.common import Fault, canonical, fields, identifier
from dot4qq_core.result_files import RESULT_EXPORT
from dot4qq_core.ssh_devices import limit_policy_deadline
from dot4qq_core.ssh_task_protocol import READ, TERMINAL
from .qq_ssh_tasks import JOB_ARG, tool

EVENT = 'devices.ssh.task.finished'
HOST_INSTRUCTIONS = (' For SSH task outputs, list_qq_ssh_task_files lists only permitted files of a terminal owner task. '
    'Use import_qq_ssh_task_file with the real listed relative path and SHA256; never treat a Windows path as a host file reference. '
    'Use a current owner turn for foreground replies. For work requested to finish later, watch_qq_ssh_task registers the real task; '
    'the original Dot needs its own native event task subscribed to devices.ssh.task.finished. A watch does not create that host task. '
    'On that event, read get_qq_ssh_task and check the terminal observation. Import selected outputs with turn_id equal to the job_id, '
    'queue them with send_qq_ssh_task_file, then send_qq_ssh_task_result once with a checked summary. '
    'Do not call prepare_qq_turn for a completion event or invent a QQ input. Completion, webhook acceptance, original Dot execution '
    'and native QQ delivery receipts are separate. Never automatically resend ambiguous tasks, files or replies.')
EVENT_DEF = {'name':EVENT, 'description':'A watched real owner-bound SSH task reached a terminal state with confirmed process exit. '
    'Read get_qq_ssh_task, inspect actual outputs, queue files with send_qq_ssh_task_file, then send_qq_ssh_task_result. '
    'Do not prepare a fake inbound QQ turn. Terminal state is not proof the owner goal succeeded.',
    'delivery':['webhook'], 'inputSchema':{'type':'object','properties':{'chat_id':{'type':'string'}},
    'required':['chat_id'],'additionalProperties':False},
    'payloadSchema':{'type':'object','properties':{'chat_id':{'type':'string'},'job_id':{'type':'string'},
        'device_id':{'type':'string'},'status':{'type':'string','enum':sorted(TERMINAL)},'source_message_id':{'type':'string'}},
        'required':['chat_id','job_id','device_id','status','source_message_id'],'additionalProperties':False}}
REQ = {'request_id':{'type':'string','minLength':1,'maxLength':80}}
TOOLS = [
    tool('watch_qq_ssh_task', 'Request one source-bound terminal notification for this existing owner task. Does not start or retry work. '
         'Original Dot must have a native event task subscribed to devices.ssh.task.finished. A registered watch or webhook ACK does not prove Dot ran or QQ received a reply. '
         'Reuse request_id; expires with the current grant and device policy.', JOB_ARG|REQ,['job_id','request_id'],[READ,'qq:read','qq:reply'],False),
    tool('send_qq_ssh_task_result', 'Original Dot queues a checked final summary for a terminal task, including after the original chat turn closes. '
         'Queue selected task files first. Does not synthesize an inbound message or automatically summarize logs. '
         'Use the same request_id after uncertainty; sending and actual QQ ACK are separate states.',
         JOB_ARG|REQ|{'text':{'type':'string','minLength':1,'maxLength':4000}},['job_id','request_id','text'],[READ,'qq:reply'],False),
    tool('send_qq_ssh_task_file', 'Queue one managed result file for this terminal owner task after the original QQ turn closes. '
         'Use artifact_id from import_qq_ssh_task_file with turn_id equal to this job_id. Queue all files before send_qq_ssh_task_result. '
         'Does not send twice on uncertainty; inspect get_qq_result_export and task receipts.',
         JOB_ARG|REQ|{'artifact_id':{'type':'string','pattern':'^artifact_[a-f0-9]{32}$'}},
         ['job_id','request_id','artifact_id'],[READ,'qq:reply',RESULT_EXPORT],False),
]
TOOL_MAP = {value['name']:value for value in TOOLS}
sha = lambda value: hashlib.sha256(value.encode()).hexdigest()


class SSHCompletion:
    def __init__(self,tasks,extensions,chat,*,clock=time.time):
        self.tasks,self.extensions,self.chat,self.db,self.clock = tasks,extensions,chat,tasks.db,clock
        self.enabled = os.getenv('DOT4QQ_SSH_TASK_COMPLETION_ENABLED','0') == '1' and tasks.enabled
        with self.db.connect() as c:
            c.executescript('''CREATE TABLE IF NOT EXISTS q4_ssh_task_watches(
                job_id TEXT PRIMARY KEY REFERENCES q4_ssh_tasks(id),request_id TEXT,
                token_hash TEXT NOT NULL,expires_at REAL NOT NULL,watch_requested INTEGER NOT NULL,
                created_at REAL NOT NULL,updated_at REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS q4_ssh_task_messages(
                reply_id TEXT PRIMARY KEY,job_id TEXT NOT NULL UNIQUE REFERENCES q4_ssh_tasks(id),
                request_id TEXT NOT NULL,fingerprint TEXT NOT NULL,text TEXT NOT NULL,state TEXT NOT NULL,
                token_hash TEXT NOT NULL,created_at REAL NOT NULL,expires_at REAL NOT NULL,
                claim_hash TEXT,claimed_at REAL,qq_message_id TEXT,ack_hash TEXT,acked_at REAL);''')

    def tools(self,principal):
        import copy
        return copy.deepcopy([t for t in TOOLS if t['name']!='send_qq_ssh_task_file' or self.extensions.results_enabled]) if self.enabled and self.tasks.tools(principal) else []

    def authorize(self,principal,scopes,chat_id):
        if not self.enabled:
            raise Fault('ssh_task_completion_disabled',403)
        return self.tasks.authorize(principal,scopes,chat_id)

    def source(self,c,principal,chat_id,job_id,auth,*,terminal=False):
        job = self.tasks.job(c,principal,chat_id,job_id)
        inventory,device,_ = self.tasks.target(auth,chat_id,job['device_id'],'tasks.read',job['workspace_id'])
        if self.tasks.route_hash(inventory,device) != job['route_hash']:
            raise Fault('ssh_task_route_changed',403)
        original = c.execute('SELECT sender_id,chat_id FROM incoming WHERE id=?',(job['source_id'],)).fetchone()
        if original is None or original['sender_id'] != os.getenv('DOT4QQ_QQ_OWNER_ID','') or original['chat_id'] != chat_id:
            raise Fault('ssh_task_owner_source_required',403)
        if terminal and (job['state'] not in TERMINAL or not job['result']
                         or json.loads(job['result']).get('process_exited') is not True):
            raise Fault('ssh_task_terminal_result_required',409)
        return job

    def context(self,principal,scopes,chat_id,job_id,bearer,*,watch_request=None,new_output=False):
        auth = self.authorize(principal,scopes,chat_id)
        with self.tasks.lock,self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            grant = self.tasks.grant(c,sha(bearer or ''),[READ,'qq:reply'])
            job = self.source(c,principal,chat_id,job_id,auth,terminal=watch_request is None)
            if new_output and c.execute('SELECT 1 FROM q4_ssh_task_messages WHERE job_id=?',(job_id,)).fetchone():
                raise Fault('ssh_task_result_already_finalized',409)
            old = c.execute('SELECT * FROM q4_ssh_task_watches WHERE job_id=?',(job_id,)).fetchone()
            if watch_request is not None and old and old['request_id'] not in (None,watch_request):
                raise Fault('ssh_task_watch_request_conflict',409)
            now = self.clock();expires = limit_policy_deadline(auth[1]['expires_at'],grant['expires_at'],now+86400)
            if old:
                c.execute('''UPDATE q4_ssh_task_watches SET token_hash=?,expires_at=?,updated_at=?,
                    request_id=COALESCE(?,request_id),watch_requested=MAX(watch_requested,?) WHERE job_id=?''',
                    (sha(bearer or ''),expires,now,watch_request,int(watch_request is not None),job_id))
            else:
                c.execute('INSERT INTO q4_ssh_task_watches VALUES(?,?,?,?,?,?,?)',
                    (job_id,watch_request,sha(bearer or ''),expires,int(watch_request is not None),now,now))
        return job

    def authorize_file_source(self,principal,chat_id,job_id):
        auth = self.authorize(principal,{READ},chat_id)
        with self.db.connect() as c:
            job = self.source(c,principal,chat_id,job_id,auth,terminal=True)
            watch = c.execute('SELECT * FROM q4_ssh_task_watches WHERE job_id=?',(job_id,)).fetchone()
            if watch is None or watch['expires_at'] <= self.clock():
                raise Fault('ssh_task_result_context_expired',403)
            self.tasks.grant(c,watch['token_hash'],[READ,'qq:reply'])
            return job['source_id']

    def status(self,job_id):
        with self.db.connect() as c:
            watch = c.execute('SELECT * FROM q4_ssh_task_watches WHERE job_id=?',(job_id,)).fetchone()
            msg = c.execute('SELECT * FROM q4_ssh_task_messages WHERE job_id=?',(job_id,)).fetchone()
            deliveries = c.execute('SELECT state,COUNT(*) n FROM deliveries WHERE event_id=? GROUP BY state',
                                  ('sshfinish_'+job_id[8:],)).fetchall()
        return {'server_event_supported':self.enabled,'event_name':EVENT,'watch_registered':bool(watch and watch['watch_requested']),
            'watch_expires_at':watch['expires_at'] if watch else None,'event_delivery_states':{r['state']:r['n'] for r in deliveries},
            'host_task_execution_verified':False,'reply':self.message_view(msg) if msg else None}

    def call(self,name,args,principal,scopes,bearer):
        definition = TOOL_MAP[name];schema=definition['inputSchema']
        fields(args,set(schema['required']))
        for key in ('chat_id','job_id','request_id'):identifier(args[key])
        if not set(definition['securitySchemes'][0]['scopes']) <= set(scopes):
            raise Fault('ssh_task_completion_scope_required',403)
        if name == 'watch_qq_ssh_task':
            self.context(principal,scopes,args['chat_id'],args['job_id'],bearer,watch_request=args['request_id'])
            self.poll_once()
            return self.status(args['job_id'])
        if name == 'send_qq_ssh_task_file':
            if not self.extensions.results_enabled:raise Fault('result_output_disabled',403)
            identifier(args['artifact_id'])
            with self.tasks.lock:
                with self.db.connect() as c:
                    imported=c.execute('''SELECT 1 FROM q4_ssh_task_artifacts WHERE artifact_id=? AND job_id=?
                        AND principal=? AND chat_id=?''',(args['artifact_id'],args['job_id'],principal,args['chat_id'])).fetchone()
                    if imported is None:raise Fault('ssh_task_result_source_mismatch',403)
                with self.extensions.results.db() as c:
                    replay=c.execute('SELECT 1 FROM artifact_exports WHERE principal_id=? AND request_id=?',
                        (principal,args['request_id'])).fetchone()
                self.context(principal,scopes,args['chat_id'],args['job_id'],bearer,new_output=not bool(replay))
                normalized = {key:value for key,value in args.items() if key != 'job_id'} | {'turn_id':args['job_id']}
                return self.extensions.call_result('send_qq_result_file',normalized,principal,scopes,job_context=True)
        if not isinstance(args['text'],str) or not 1 <= len(args['text'].strip()) <= 4000 or '\x00' in args['text']:
            raise Fault('ssh_task_invalid_result_text')
        auth = self.authorize(principal,scopes,args['chat_id']);fingerprint=sha(canonical(args))
        with self.tasks.lock,self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            job = self.source(c,principal,args['chat_id'],args['job_id'],auth,terminal=True)
            grant = self.tasks.grant(c,sha(bearer or ''),[READ,'qq:reply'])
            old = c.execute('SELECT * FROM q4_ssh_task_messages WHERE job_id=?',(job['id'],)).fetchone()
            if old:
                if old['fingerprint'] != fingerprint:raise Fault('ssh_task_result_already_finalized',409)
                return self.message_view(old)|{'replayed':True}
            if c.execute("SELECT COUNT(*) FROM q4_ssh_task_messages WHERE state IN ('queued','sending')").fetchone()[0] >= 64:
                raise Fault('ssh_task_result_queue_full',429)
            c.execute('INSERT INTO q4_ssh_task_messages VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                ('sshreply_'+secrets.token_hex(16),job['id'],args['request_id'],fingerprint,args['text'],'queued',sha(bearer or ''),
                 self.clock(),limit_policy_deadline(auth[1]['expires_at'],self.clock()+300,grant['expires_at']),None,None,None,None,None))
            row = c.execute('SELECT * FROM q4_ssh_task_messages WHERE job_id=?',(job['id'],)).fetchone()
        self.chat.notify(self.chat.outgoing)
        return self.message_view(row)|{'replayed':False}

    def poll_once(self):
        if not self.enabled:return
        with self.db.connect() as c:
            rows = c.execute('''SELECT j.*,w.token_hash watch_token,w.expires_at watch_expires FROM q4_ssh_tasks j
                JOIN q4_ssh_task_watches w ON w.job_id=j.id WHERE w.watch_requested=1 AND w.expires_at>?
                AND j.state IN (?,?,?,?,?) AND j.result IS NOT NULL ORDER BY j.observed_at LIMIT 128''',
                (self.clock(),*sorted(TERMINAL))).fetchall()
            for row in rows:
                try:
                    grant=self.tasks.grant(c,row['watch_token'],[READ,'qq:reply'])
                    auth=self.authorize(row['principal'],grant['scopes'].split(),row['chat_id'])
                    self.source(c,row['principal'],row['chat_id'],row['id'],auth,terminal=True)
                except Fault:continue
                event_id='sshfinish_'+row['id'][8:]
                original=c.execute('SELECT message_id FROM incoming WHERE id=?',(row['source_id'],)).fetchone()
                body=canonical({'eventId':event_id,'name':EVENT,'timestamp':datetime.fromtimestamp(
                    row['observed_at'],timezone.utc).isoformat().replace('+00:00','Z'),'data':{
                        'chat_id':row['chat_id'],'job_id':row['id'],'device_id':row['device_id'],
                        'status':row['state'],'source_message_id':original['message_id']},'cursor':None})
                subscriptions=c.execute('SELECT id FROM subscriptions WHERE principal=? AND name=? AND arguments=? AND expires_at>?',
                    (row['principal'],EVENT,canonical({'chat_id':row['chat_id']}),self.clock())).fetchall()
                for sub in subscriptions:
                    c.execute('INSERT OR IGNORE INTO deliveries(subscription_id,event_id,body) VALUES(?,?,?)',(sub['id'],event_id,body))

    def can_deliver_event(self,principal,event_id):
        if not event_id.startswith('sshfinish_'):return True
        if not re.fullmatch(r'sshfinish_[a-f0-9]{32}',event_id):return False
        job_id='sshtask_'+event_id[len('sshfinish_'):]
        try:
            with self.db.connect() as c:
                watch=c.execute('SELECT * FROM q4_ssh_task_watches WHERE job_id=?',(job_id,)).fetchone()
                job=c.execute('SELECT * FROM q4_ssh_tasks WHERE id=? AND principal=?',(job_id,principal)).fetchone()
                if watch is None or job is None or not watch['watch_requested'] or watch['expires_at']<=self.clock():return False
                grant=self.tasks.grant(c,watch['token_hash'],[READ,'qq:reply'])
                auth=self.authorize(principal,grant['scopes'].split(),job['chat_id'])
                self.source(c,principal,job['chat_id'],job_id,auth,terminal=True)
            return True
        except Fault:return False

    @staticmethod
    def message_view(row):
        return {key:row[key] for key in ('reply_id','job_id','state','qq_message_id')}|{
            'delivery_confirmed':row['state']=='sent','requires_review':row['state']=='needs_review'}

    def pending_files(self,job_id):
        for queue in (self.extensions.deliveries,self.extensions.result_deliveries):
            if queue is None:continue
            with queue.store.db() as c:
                if c.execute('''SELECT 1 FROM artifact_exports e JOIN artifact_export_origins o ON o.export_id=e.export_id
                    WHERE o.turn_id=? AND e.state IN ('queued','claimed','sending') LIMIT 1''',(job_id,)).fetchone():return True
        return False

    def claim(self,c):
        if not self.enabled:return None
        c.execute("UPDATE q4_ssh_task_messages SET state='needs_review' WHERE state='sending' AND claimed_at<?",(self.clock()-90,))
        rows=c.execute('''SELECT m.*,j.chat_id,i.message_id,j.principal FROM q4_ssh_task_messages m
            JOIN q4_ssh_tasks j ON j.id=m.job_id JOIN incoming i ON i.id=j.source_id
            WHERE m.state='queued' ORDER BY m.created_at LIMIT 64''').fetchall()
        for row in rows:
            try:
                grant=self.tasks.grant(c,row['token_hash'],[READ,'qq:reply'])
                auth=self.authorize(row['principal'],grant['scopes'].split(),row['chat_id'])
                self.source(c,row['principal'],row['chat_id'],row['job_id'],auth,terminal=True)
                if row['expires_at']<=self.clock():raise Fault('ssh_task_result_expired',403)
            except Fault:
                c.execute("UPDATE q4_ssh_task_messages SET state='expired' WHERE reply_id=?",(row['reply_id'],));continue
            if self.pending_files(row['job_id']):continue
            if c.execute('SELECT 1 FROM q4_ssh_task_messages WHERE claimed_at>?',(self.clock()-1,)).fetchone():return None
            token=secrets.token_urlsafe(32)
            c.execute("UPDATE q4_ssh_task_messages SET state='sending',claim_hash=?,claimed_at=? WHERE reply_id=?",(sha(token),self.clock(),row['reply_id']))
            return {'reply_id':row['reply_id'],'chat_id':row['chat_id'],'message_id':row['message_id'],
                'text':row['text'],'segments':[{'type':'text','text':row['text']}],'quote_message_id':None,'claim_token':token}
        return None

    def ack(self,c,msg):
        row=c.execute('SELECT * FROM q4_ssh_task_messages WHERE reply_id=?',(msg.reply_id,)).fetchone()
        if row is None:return None
        if not row['claim_hash'] or not hmac.compare_digest(row['claim_hash'],sha(msg.claim_token)):
            raise ValueError('ssh_task_result_claim_denied')
        if (msg.delivered and (not msg.qq_message_id or not re.fullmatch(r'-?[0-9]{1,32}',msg.qq_message_id) or int(msg.qq_message_id)==0)
                or not msg.delivered and msg.qq_message_id is not None):raise ValueError('ssh_task_result_invalid_ack')
        fingerprint=sha(canonical({'delivered':msg.delivered,'id':msg.qq_message_id}))
        if row['ack_hash'] and row['ack_hash']!=fingerprint:raise ValueError('ssh_task_result_ack_conflict')
        if not row['ack_hash']:
            c.execute('UPDATE q4_ssh_task_messages SET state=?,qq_message_id=?,ack_hash=?,acked_at=? WHERE reply_id=?',
                ('sent' if msg.delivered else 'needs_review',msg.qq_message_id,fingerprint,self.clock(),msg.reply_id))
            if msg.delivered:
                job=c.execute('SELECT chat_id FROM q4_ssh_tasks WHERE id=?',(row['job_id'],)).fetchone()
                c.execute('INSERT OR IGNORE INTO q4_native_cache VALUES(?,?,?,?,?,?)',
                    (job['chat_id'],msg.qq_message_id,'assistant',row['text'],canonical([{'type':'text','text':row['text']}]),
                     datetime.fromtimestamp(row['created_at'],timezone.utc).isoformat().replace('+00:00','Z')))
        return {'ok':True,**self.message_view(c.execute('SELECT * FROM q4_ssh_task_messages WHERE reply_id=?',(msg.reply_id,)).fetchone())}
