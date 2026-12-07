"""Source-bound task ledger for separately granted SSH execution templates.

The bridge routes approved work; the installed native Codex handles Codex work.
There is no arbitrary shell or automatic repeat of an uncertain submission.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time

from dot4qq_connect.common import Fault, canonical, fields
from dot4qq_core.ssh_devices import limit_policy_deadline, public_device, resolve_device
from dot4qq_core.ssh_task_protocol import READ, RUN, CANCEL, JOB, KIND, TERMINAL

REQUEST = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{7,127}\Z')


def tool(name, description, properties, required, scopes, read_only=True):
    return {'name': name, 'description': description,
        'inputSchema': {'type': 'object', 'properties': {'chat_id': {'type': 'string', 'minLength': 1, 'maxLength': 80}, **properties},
            'required': ['chat_id', *required], 'additionalProperties': False},
        'securitySchemes': [{'type': 'oauth2', 'scopes': list(scopes)}],
        'annotations': {'readOnlyHint': read_only, 'destructiveHint': False,
                        'openWorldHint': True, 'idempotentHint': True}}


DEVICE = {'device': {'type': 'string', 'minLength': 1, 'maxLength': 253}}
JOB_ARG = {'job_id': {'type': 'string', 'pattern': '^sshtask_[a-f0-9]{32}$'}}
TOOLS = [
    tool('list_qq_ssh_task_workspaces', 'List explicitly granted task workspaces and templates. Each task writes only in a fresh directory. '
         'Starting a task requires the corresponding Windows user to be signed in; lock/reboot behavior needs separate acceptance. '
         'Native workspace-write sandbox permits reading files readable by the Windows account; no external MCP, plugins, hooks or command-network access. '
         'Listing does not establish that the sandbox is ready.', DEVICE, ['device'], [READ]),
    tool('start_qq_ssh_task', 'Start a new source-bound task in an operator-created trial workspace. runtime.check performs fixed runtime/sandbox checks without a model; '
         'Requires the corresponding Windows user to be signed in, without requiring an open Codex client. '
         'codex.new invokes the existing native Codex and its account only when the owner explicitly requests Codex work. '
         'No existing-thread continuation or arbitrary command. Reuse request_id after uncertainty, then query job_id; never replace it to retry execution. '
         'Native sandbox writes only in the new task directory, permits current-account file reads, denies command-network access. '
         'A task lease survives SSH disconnects briefly and is renewed only while the original execution grant remains valid.',
         DEVICE | {'workspace_id': {'type': 'string', 'pattern': '^[a-z0-9][a-z0-9-]{0,63}$'},
         'kind': {'type': 'string', 'enum': sorted(KIND)}, 'instruction': {'type': 'string', 'maxLength': 8000},
         'timeout_seconds': {'type': 'integer', 'minimum': 30, 'maximum': 600},
         'turn_id': {'type': 'string', 'minLength': 1, 'maxLength': 100},
         'request_id': {'type': 'string', 'pattern': '^[A-Za-z0-9][A-Za-z0-9_.-]{7,127}$'}},
         ['device','workspace_id','kind','turn_id','request_id'], [READ, RUN, 'qq:read', 'qq:reply'], False),
    tool('get_qq_ssh_task', 'Observe a source-bound SSH task and bounded final results; does not restart or extend its deadline. '
         'Cached state, stale heartbeat and unreachable device are reported separately. completion reports separately registered terminal events and QQ receipts.', JOB_ARG, ['job_id'], [READ]),
    tool('cancel_qq_ssh_task', 'Request cancellation of this chat\'s task. cancel_requested is not stopped. '
         'Only a native terminal event and process exit confirm the corresponding stop fields. No PID or arbitrary process selection.',
         JOB_ARG, ['job_id'], [READ, CANCEL, 'qq:reply'], False)]
TOOL_MAP = {t['name']: t for t in TOOLS}


class SSHTasks:
    def __init__(self, cfg, db, routes, *, clock=time.time):
        self.cfg, self.db, self.routes, self.clock = cfg, db, routes, clock
        self.enabled = os.getenv('DOT4QQ_SSH_TASKS_ENABLED', '0') == '1' and routes.enabled
        self.scopes = frozenset({READ,RUN,CANCEL}) if self.enabled else frozenset()
        self.lock = threading.RLock()
        with db.connect() as c:
            c.executescript('''CREATE TABLE IF NOT EXISTS q4_ssh_tasks(
                id TEXT PRIMARY KEY,principal TEXT NOT NULL,chat_id TEXT NOT NULL,
                source_id TEXT NOT NULL REFERENCES incoming(id),turn_id TEXT NOT NULL,
                request_id TEXT NOT NULL,fingerprint TEXT NOT NULL,content_hash TEXT NOT NULL,
                device_id TEXT NOT NULL,workspace_id TEXT NOT NULL,kind TEXT NOT NULL,
                state TEXT NOT NULL,created_at REAL NOT NULL,deadline REAL NOT NULL,
                token_hash TEXT NOT NULL,route_hash TEXT NOT NULL,result TEXT,
                observed_at REAL,error_code TEXT,next_check REAL NOT NULL,
                UNIQUE(principal,chat_id,request_id));
                CREATE INDEX IF NOT EXISTS q4_ssh_tasks_poll ON q4_ssh_tasks(state,next_check);''')

    def tools(self, principal):
        if not self.enabled or principal != 'oauth:owner': return []
        try: self.routes.configuration()
        except Fault: return []
        import copy
        return copy.deepcopy(TOOLS)

    def authorize(self, principal, scopes, chat_id, required_scope=READ):
        if not self.enabled: raise Fault('ssh_tasks_disabled',403)
        return self.routes.authorize(principal,scopes,chat_id,required_scope)

    @staticmethod
    def route_hash(inventory, device):
        return hashlib.sha256(canonical({'ssh':inventory['ssh_executable'],'known_hosts':inventory['known_hosts_file'],
                                        'device':device}).encode()).hexdigest()

    def target(self, auth, chat_id, selector, operation, workspace=None):
        inventory,policy,grants = auth
        device=resolve_device([d for d in inventory['devices'] if d['id'] in grants],selector)
        grant=next(g for g in policy['grants'] if g['chat_id']==chat_id and g['device_id']==device['id'])
        allowed=grant.get('task_workspaces',[])
        if ('tasks' not in device or operation not in grant['capabilities'] or not allowed
                or not set(allowed)<=device['tasks']['workspaces'].keys() or workspace is not None and workspace not in allowed):
            raise Fault('ssh_task_capability_denied',403)
        return inventory,device,allowed

    def grant(self,c,token_hash,required):
        row=c.execute('SELECT * FROM oauth_access WHERE digest=?',(token_hash,)).fetchone()
        if (row is None or row['expires_at']<=self.clock() or row['resource']!=self.cfg.oauth_base_url+'/mcp'
                or not set(required)<=set(row['scopes'].split())):
            raise Fault('ssh_task_execution_grant_expired',403)
        return row

    def source(self,c,args,principal):
        row=c.execute('SELECT * FROM q4_turns WHERE id=? AND chat_id=? AND principal=?',
                      (args['turn_id'],args['chat_id'],principal)).fetchone()
        if row is None or row['state']!='open' or row['expires_at']<=self.clock():
            raise Fault('ssh_task_active_owner_turn_required',403)
        sources=c.execute('''SELECT i.id,i.chat_id,i.sender_id FROM q4_turn_items t JOIN incoming i ON i.id=t.incoming_id
                           WHERE t.turn_id=? ORDER BY i.received_at,i.id''',(row['id'],)).fetchall()
        if not sources or any(r['chat_id']!=args['chat_id'] or r['sender_id']!=os.getenv('DOT4QQ_QQ_OWNER_ID','') for r in sources):
            raise Fault('ssh_task_owner_source_required',403)
        return sources[0]['id']

    def job(self,c,principal,chat_id,job_id):
        if not isinstance(job_id,str) or not JOB.fullmatch(job_id): raise Fault('ssh_task_invalid_id')
        row=c.execute('SELECT * FROM q4_ssh_tasks WHERE id=? AND principal=? AND chat_id=?',(job_id,principal,chat_id)).fetchone()
        if row is None: raise Fault('ssh_task_not_found',404)
        return row

    def view(self,row):
        data={k:row[k] for k in ('id','device_id','workspace_id','kind','state','created_at','deadline','observed_at','error_code')}
        data.update(task=json.loads(row['result']) if row['result'] else None,
                    result_is_untrusted=True,automatic_QQ_wakeup_available=False,execution_retried=False)
        completion=getattr(self,'completion',None)
        if completion is not None and completion.enabled:data['completion']=completion.status(row['id'])
        advanced=getattr(self,'advanced',None)
        if advanced is not None:
            options=advanced.options(row['id'])
            if options:data['work_context']={k:options.get(k) for k in ('parent_job_id','command_id','workspace_mode','history_thread_id')}
        return data

    def execution_requirements(self,row,auth):
        advanced=getattr(self,'advanced',None)
        return advanced.requirements(row,auth) if advanced is not None else {READ,RUN,'qq:read','qq:reply'}

    def remember(self,job_id,result):
        with self.db.connect() as c:
            row=c.execute('SELECT * FROM q4_ssh_tasks WHERE id=?',(job_id,)).fetchone()
            if (result['fingerprint']!=row['fingerprint'] or result['workspace_id']!=row['workspace_id']
                    or result['kind']!=row['kind'] or result['deadline']>row['deadline']):
                raise Fault('ssh_task_identity_mismatch',502)
            advanced=getattr(self,'advanced',None)
            options=advanced.options(job_id,c) if advanced is not None else None
            if options:
                if result.get('parent_job_id')!=options['parent_job_id'] or result.get('workspace_mode')!=options['workspace_mode']:
                    raise Fault('ssh_task_identity_mismatch',502)
                if options.get('history_thread_id') and result.get('thread_id')==options['history_thread_id']:
                    raise Fault('ssh_task_identity_mismatch',502)
                if options['parent_job_id'] and result.get('thread_id'):
                    parent=self.job(c,row['principal'],row['chat_id'],options['parent_job_id'])
                    parent_result=json.loads(parent['result']) if parent['result'] else {}
                    if result['thread_id']!=parent_result.get('thread_id'):raise Fault('ssh_task_identity_mismatch',502)
            c.execute('UPDATE q4_ssh_tasks SET state=?,result=?,observed_at=?,error_code=?,next_check=? WHERE id=?',
                (result['state'],canonical(result),self.clock(),None,self.clock()+5,job_id))

    def observe(self,row,auth,*,renew=False):
        inventory,device,_=self.target(auth,row['chat_id'],row['device_id'],'tasks.read',row['workspace_id'])
        if self.route_hash(inventory,device)!=row['route_hash']: raise Fault('ssh_task_route_changed',403)
        args={'job_id':row['id']}
        if renew:
            required=self.execution_requirements(row,auth)
            with self.db.connect() as c:self.grant(c,row['token_hash'],required)
            self.target(auth,row['chat_id'],row['device_id'],'tasks.submit',row['workspace_id'])
            args['lease_until']=limit_policy_deadline(auth[1]['expires_at'],self.clock()+60,row['deadline'])
        result=self.routes.transport.task(inventory,device,'tasks.read',args)['result']
        self.remember(row['id'],result)

    def call(self,name,args,principal,scopes,bearer):
        definition=TOOL_MAP[name];schema=definition['inputSchema']
        fields(args,set(schema['required']),set(schema['properties'])-set(schema['required']))
        if not isinstance(args['chat_id'],str) or not 1<=len(args['chat_id'])<=80: raise Fault('ssh_task_invalid_chat')
        for scope in definition['securitySchemes'][0]['scopes']:
            if scope not in scopes:raise Fault('ssh_task_scope_required',403)
        auth=self.authorize(principal,scopes,args['chat_id'])
        if name=='list_qq_ssh_task_workspaces':
            inventory,device,allowed=self.target(auth,args['chat_id'],args['device'],'tasks.workspaces.list')
            result=self.routes.transport.task(inventory,device,'tasks.workspaces.list',{'workspace_ids':allowed})
            if self.authorize(principal,scopes,args['chat_id'])!=auth: raise Fault('ssh_task_authorization_changed',403)
            return {'device':public_device(device,auth[2][device['id']]),'sample':result}
        if name=='start_qq_ssh_task':return self.submit(args,principal,scopes,bearer,auth)
        with self.lock,self.db.connect() as c:row=self.job(c,principal,args['chat_id'],args['job_id'])
        self.target(auth,args['chat_id'],row['device_id'],
                    'tasks.cancel' if name=='cancel_qq_ssh_task' else 'tasks.read',row['workspace_id'])
        try:
            if name=='cancel_qq_ssh_task':
                inventory,device,_=self.target(auth,args['chat_id'],row['device_id'],'tasks.cancel',row['workspace_id'])
                if self.route_hash(inventory,device)!=row['route_hash']:raise Fault('ssh_task_route_changed',403)
                result=self.routes.transport.task(inventory,device,'tasks.cancel',{'job_id':row['id']})['result']
                self.remember(row['id'],result)
            else:self.observe(row,auth)
        except Fault as exc:
            with self.db.connect() as c:c.execute('UPDATE q4_ssh_tasks SET error_code=? WHERE id=?',(exc.code,row['id']))
        if self.authorize(principal,scopes,args['chat_id'])!=auth: raise Fault('ssh_task_authorization_changed',403)
        with self.db.connect() as c:return self.view(self.job(c,principal,args['chat_id'],row['id']))

    def submit(self,args,principal,scopes,bearer,auth,*,extension=None):
        if not isinstance(args['request_id'],str) or not REQUEST.fullmatch(args['request_id']):raise Fault('ssh_task_invalid_request_id')
        kind=args['kind'];instruction=args.get('instruction','');timeout=args.get('timeout_seconds',300)
        if (not isinstance(kind,str) or kind not in KIND or (extension is None and kind not in ('runtime.check','codex.new'))
                or not isinstance(instruction,str) or len(instruction)>8000 or '\x00' in instruction
                or kind.startswith('codex.') and not instruction.strip() or kind in ('runtime.check','command.run') and instruction
                or type(timeout) is not int or not 30<=timeout<=600
                or not isinstance(args['turn_id'],str) or not 1<=len(args['turn_id'])<=100
                or not isinstance(args['workspace_id'],str) or re.fullmatch('[a-z0-9][a-z0-9-]{0,63}',args['workspace_id']) is None):
            raise Fault('ssh_task_invalid_arguments')
        inventory,device,_=self.target(auth,args['chat_id'],args['device'],'tasks.submit',args['workspace_id'])
        stable={'chat_id':args['chat_id'],'turn_id':args['turn_id'],'device_id':device['id'],'workspace_id':args['workspace_id'],
                'kind':kind,'instruction':instruction,'timeout_seconds':timeout}
        if extension is not None:stable['work_context']=extension
        fingerprint=hashlib.sha256(canonical(stable).encode()).hexdigest()
        token_hash=hashlib.sha256((bearer or '').encode()).hexdigest();now=self.clock()
        content_hash=hashlib.sha256(canonical({k:v for k,v in stable.items() if k!='timeout_seconds'}).encode()).hexdigest()
        with self.lock,self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            required={READ,RUN,'qq:read','qq:reply'} | (set(extension['required_scopes']) if extension else set())
            grant=self.grant(c,token_hash,required)
            old=c.execute('SELECT * FROM q4_ssh_tasks WHERE principal=? AND chat_id=? AND request_id=?',
                          (principal,args['chat_id'],args['request_id'])).fetchone()
            if old:
                if old['fingerprint']!=fingerprint:raise Fault('ssh_task_request_conflict',409)
                return self.view(old)|{'replayed':True}
            source=self.source(c,args,principal)
            if c.execute('SELECT 1 FROM q4_ssh_tasks WHERE principal=? AND chat_id=? AND content_hash=?',
                         (principal,args['chat_id'],content_hash)).fetchone():raise Fault('ssh_task_duplicate_source',409)
            if c.execute('SELECT COUNT(*) FROM q4_ssh_tasks').fetchone()[0]>=4096:raise Fault('ssh_task_journal_full',507)
            known=c.execute('SELECT device_id,state,result FROM q4_ssh_tasks').fetchall()
            active=[r for r in known if r['state'] not in TERMINAL or r['result'] and json.loads(r['result']).get('process_exited') is not True]
            if len(active)>=4 or device['id'] in {r['device_id'] for r in active}:raise Fault('ssh_task_device_busy',409)
            job_id='sshtask_'+secrets.token_hex(16)
            deadline=limit_policy_deadline(auth[1]['expires_at'],now+timeout,grant['expires_at'])
            if deadline-now<30:raise Fault('ssh_task_execution_grant_too_short',403)
            c.execute('INSERT INTO q4_ssh_tasks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (job_id,principal,args['chat_id'],source,args['turn_id'],args['request_id'],fingerprint,content_hash,
                 device['id'],args['workspace_id'],kind,'submitting',now,deadline,token_hash,
                 self.route_hash(inventory,device),None,None,None,now+5))
            if extension is not None:self.advanced.record(c,job_id,extension)
        payload={'job_id':job_id,'workspace_id':args['workspace_id'],'kind':kind,'instruction':instruction,
                 'fingerprint':fingerprint,'deadline':deadline,'lease_until':min(now+60,deadline)}
        if extension is not None:
            payload['work_context']={k:extension[k] for k in ('parent_job_id','command_id','workspace_mode')}
            if extension.get('history_thread_id'):payload['work_context']['history_thread_id']=extension['history_thread_id']
        try:
            if self.authorize(principal,scopes,args['chat_id'])!=auth:raise Fault('ssh_task_authorization_changed',403)
            if extension is not None:
                for operation in extension['capabilities']:
                    self.target(auth,args['chat_id'],device['id'],operation,args['workspace_id'])
            result=self.routes.transport.task(inventory,device,'tasks.submit',payload)['result']
            self.remember(job_id,result)
        except Fault as exc:
            with self.db.connect() as c:c.execute("UPDATE q4_ssh_tasks SET state='needs_review',error_code=? WHERE id=?",(exc.code,job_id))
        if self.authorize(principal,scopes,args['chat_id'])!=auth: raise Fault('ssh_task_authorization_changed',403)
        with self.db.connect() as c:return self.view(self.job(c,principal,args['chat_id'],job_id))

    def poll_once(self):
        if not self.enabled:return
        with self.db.connect() as c:
            rows=c.execute('SELECT * FROM q4_ssh_tasks WHERE state NOT IN (?,?,?,?,?) AND next_check<=? ORDER BY next_check LIMIT 4',
                           (*sorted(TERMINAL),self.clock())).fetchall()
        for row in rows:
            try:
                auth=self.authorize(row['principal'],{READ},row['chat_id'])
                renew=False
                try:
                    required=self.execution_requirements(row,auth)
                    with self.db.connect() as c:self.grant(c,row['token_hash'],required)
                    self.target(auth,row['chat_id'],row['device_id'],'tasks.submit',row['workspace_id'])
                    renew=row['deadline']>self.clock()
                except Fault:pass
                self.observe(row,auth,renew=renew)
            except Fault as exc:
                with self.db.connect() as c:c.execute('UPDATE q4_ssh_tasks SET error_code=?,next_check=? WHERE id=?',
                    (exc.code,self.clock()+5,row['id']))
