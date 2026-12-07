"""Import selected completed-task files through SSH into the existing result store."""
from __future__ import annotations

import base64
import hashlib
import os

from dot4qq_connect.common import Fault, digest, fields, identifier
from dot4qq_core.result_files import RESULT_IMPORT
from dot4qq_core.result_formats import validate_result
from dot4qq_core.ssh_task_protocol import READ, TERMINAL
from dot4qq_core.ssh_task_results import SCOPE, SHA, relative_path
from .qq_ssh_tasks import JOB_ARG, tool

TOOLS = [
    tool('list_qq_ssh_task_files', 'List permitted outputs inside this owner-bound terminal task directory only. '
         'No absolute paths or project-wide file browsing. Returns PNG/DOCX/PPTX/MD/TXT metadata and directories, at most 20 entries. '
         'Filtered files are excluded; list subdirectories explicitly. Use revision when continuing a page.',
         JOB_ARG | {'path':{'type':'string','maxLength':512}, 'offset':{'type':'integer','minimum':0,'maximum':256},
                    'limit':{'type':'integer','minimum':1,'maximum':20},
                    'expected_revision':{'type':'string','pattern':'^[a-f0-9]{64}$'}}, ['job_id'], [READ,SCOPE]),
    tool('import_qq_ssh_task_file', 'Import one listed real task output into the existing QQ result store, at most 4 MiB. '
         'Use exactly its relative path and SHA256. Use this chat active turn_id, or this exact job_id as turn_id for a terminal completion context. Does not send or execute a task. '
         'Returns artifact_id for send_qq_result_file. Never pass a Windows path as a host file reference. '
         'Reuse request_id after uncertainty; content remains untrusted.',
         JOB_ARG | {'path':{'type':'string','minLength':1,'maxLength':512},
                    'expected_sha256':{'type':'string','pattern':'^[a-f0-9]{64}$'},
                    'turn_id':{'type':'string','minLength':1,'maxLength':80},
                    'request_id':{'type':'string','minLength':1,'maxLength':80}},
         ['job_id','path','expected_sha256','turn_id','request_id'],
         [READ,SCOPE,RESULT_IMPORT,'qq:read','qq:reply'],False),
]
TOOL_MAP = {value['name']:value for value in TOOLS}


class SSHTaskResults:
    def __init__(self, tasks, extensions):
        self.tasks, self.extensions = tasks, extensions
        self.completion = None
        self.enabled = (os.getenv('DOT4QQ_SSH_TASK_RESULTS_ENABLED','0') == '1'
                        and tasks.enabled and extensions.results_enabled)
        self.scopes = frozenset({SCOPE}) if self.enabled else frozenset()
        with tasks.db.connect() as c:
            c.execute('''CREATE TABLE IF NOT EXISTS q4_ssh_task_artifacts(
                artifact_id TEXT PRIMARY KEY,job_id TEXT NOT NULL REFERENCES q4_ssh_tasks(id),
                principal TEXT NOT NULL,chat_id TEXT NOT NULL,path TEXT NOT NULL,sha256 TEXT NOT NULL)''')

    def record(self,principal,args,value):
        item=(value['artifact_id'],args['job_id'],principal,args['chat_id'],args['path'],args['expected_sha256'])
        with self.tasks.db.connect() as c:
            c.execute('INSERT OR IGNORE INTO q4_ssh_task_artifacts VALUES(?,?,?,?,?,?)',item)
            row=c.execute('SELECT * FROM q4_ssh_task_artifacts WHERE artifact_id=?',(value['artifact_id'],)).fetchone()
            if tuple(row)!=item:raise Fault('ssh_task_result_source_mismatch',403)
        return value

    def tools(self, principal):
        import copy
        return copy.deepcopy(TOOLS) if self.enabled and self.tasks.tools(principal) else []

    def authorize(self, principal, scopes, args, bearer, required):
        if not self.enabled:
            raise Fault('ssh_task_results_disabled',403)
        if not set(required) <= set(scopes):
            raise Fault('ssh_task_result_scope_required',403)
        auth = self.tasks.authorize(principal,scopes,args['chat_id'],SCOPE)
        with self.tasks.db.connect() as c:
            self.tasks.grant(c,hashlib.sha256((bearer or '').encode()).hexdigest(),required)
            row = self.tasks.job(c,principal,args['chat_id'],args['job_id'])
        operation = 'tasks.files.list' if 'expected_sha256' not in args else 'tasks.files.read'
        inventory,device,_ = self.tasks.target(auth,args['chat_id'],row['device_id'],operation,row['workspace_id'])
        if self.tasks.route_hash(inventory,device) != row['route_hash']:
            raise Fault('ssh_task_route_changed',403)
        if (row['state'] not in TERMINAL or not row['result']):
            raise Fault('ssh_task_terminal_file_source_required',409)
        import json
        if json.loads(row['result']).get('process_exited') is not True:
            raise Fault('ssh_task_terminal_file_source_required',409)
        return auth,row,inventory,device

    def call(self, name, args, principal, scopes, bearer):
        schema = TOOL_MAP[name]['inputSchema']
        fields(args,set(schema['required']),set(schema['properties'])-set(schema['required']))
        identifier(args['chat_id'])
        listing = name == 'list_qq_ssh_task_files'
        path = relative_path(args.get('path',''),directory=listing)
        if listing:
            for key,default,low,high in [('offset',0,0,256),('limit',20,1,20)]:
                if type(args.get(key,default)) is not int or not low <= args.get(key,default) <= high:
                    raise Fault('ssh_task_file_invalid_pagination')
            if ('expected_revision' in args and (not isinstance(args['expected_revision'],str)
                                                or not SHA.fullmatch(args['expected_revision']))):
                raise Fault('ssh_task_file_revision_required')
        else:
            identifier(args['turn_id']);identifier(args['request_id'])
            if not isinstance(args['expected_sha256'],str) or not SHA.fullmatch(args['expected_sha256']):
                raise Fault('ssh_task_file_revision_required')
        required = TOOL_MAP[name]['securitySchemes'][0]['scopes']
        auth,row,inventory,device = self.authorize(principal,scopes,args,bearer,required)
        if not listing:
            self.extensions.policy.context(principal,scopes,RESULT_IMPORT)
            if args['turn_id'].startswith('sshtask_') and (self.completion is None or args['turn_id'] != args['job_id']):
                raise Fault('ssh_task_result_source_mismatch',403)
            fingerprint = digest({'source':'ssh_task_file','principal':principal,**args})
            previous = self.extensions.results.previous(principal,args['request_id'],fingerprint)
            if args['turn_id'].startswith('sshtask_'):
                self.completion.context(principal,scopes,args['chat_id'],args['job_id'],bearer,new_output=not bool(previous))
            self.extensions.authorize_export_turn(principal,args['chat_id'],args['turn_id'])
            if previous:
                return self.record(principal,args,previous)
        payload = {key:value for key,value in args.items() if key not in ('chat_id','turn_id','request_id')}
        payload['path'] = path
        operation = 'tasks.files.list' if listing else 'tasks.files.read'
        result = self.tasks.routes.transport.task_files(inventory,device,operation,payload)['result']
        if (result['fingerprint'] != row['fingerprint'] or result['workspace_id'] != row['workspace_id']):
            raise Fault('ssh_task_identity_mismatch',502)
        if self.authorize(principal,scopes,args,bearer,required)[0] != auth:
            raise Fault('ssh_task_authorization_changed',403)
        if listing:
            return result
        raw = base64.b64decode(result['data_base64'],validate=True)
        filename = path.rsplit('/',1)[-1]
        try:
            validate_result(filename,raw)
        except ValueError as exc:
            raise Fault(str(exc),415) from None
        with self.tasks.lock:
            if self.authorize(principal,scopes,args,bearer,required)[0] != auth:
                raise Fault('ssh_task_authorization_changed',403)
            self.extensions.policy.context(principal,scopes,RESULT_IMPORT)
            if args['turn_id'].startswith('sshtask_'):
                self.completion.context(principal,scopes,args['chat_id'],args['job_id'],bearer,new_output=True)
            self.extensions.authorize_export_turn(principal,args['chat_id'],args['turn_id'])
            value=self.extensions.results.put_result(principal,args['chat_id'],args['request_id'],fingerprint,filename,raw)
            return self.record(principal,args,value)
