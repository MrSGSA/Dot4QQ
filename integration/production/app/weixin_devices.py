"""Owner-authorized Weixin routing to fixed SSH probes and new Codex tasks."""
from __future__ import annotations

import json
import secrets
import threading
import time

from dot4qq_connect.common import Fault, canonical, digest, fields
from dot4qq_core.ssh_devices import DEVICE_ID, Grants, Inventory, SSHTransport, limit_policy_deadline, public_device, resolve_device
from dot4qq_core.ssh_probe import OPERATIONS as PROBES
from dot4qq_core.ssh_task_protocol import JOB, TERMINAL
from dot4qq_core.weixin_binding import identifier
from dot4qq_core.weixin_permissions import CHAT_SCOPES

DEVICES_READ = 'weixin:devices.read'
TASK_READ, TASK_RUN, TASK_CANCEL = 'weixin:tasks.read', 'weixin:tasks.run', 'weixin:tasks.cancel'
DEVICE_SCOPES = frozenset({DEVICES_READ, TASK_READ, TASK_RUN, TASK_CANCEL})
EXECUTION_SCOPES = CHAT_SCOPES | {TASK_READ, TASK_RUN}
TASK_OPERATIONS = {'tasks.workspaces.list': TASK_READ, 'tasks.read': TASK_READ,
                   'tasks.submit': TASK_RUN, 'tasks.cancel': TASK_CANCEL}
OPERATION_SCOPES = {**dict.fromkeys(PROBES, DEVICES_READ), **TASK_OPERATIONS}
KIND = 'codex.new'


class WeixinDevices:
    def __init__(self, channel, inventory, grants):
        self.channel, self.db = channel, channel.db
        self.inventory, self.grants = Inventory(inventory), grants
        self.transport = SSHTransport()
        self.lock = threading.Lock()
        with self.db.connect() as c:
            c.executescript('''
                CREATE TABLE IF NOT EXISTS wx_codex_tasks(
                    id TEXT PRIMARY KEY, chat_id TEXT NOT NULL,
                    source_id TEXT NOT NULL REFERENCES wx_incoming(id),
                    turn_id TEXT NOT NULL REFERENCES wx_turns(id),
                    request_id TEXT NOT NULL, fingerprint TEXT NOT NULL, content_hash TEXT NOT NULL,
                    device_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
                    state TEXT NOT NULL, created_at REAL NOT NULL, deadline REAL NOT NULL,
                    token_digest TEXT NOT NULL, route_digest TEXT NOT NULL,
                    result TEXT, observed_at REAL, error_code TEXT, next_check REAL NOT NULL,
                    UNIQUE(chat_id,request_id), UNIQUE(source_id,content_hash));
                CREATE INDEX IF NOT EXISTS wx_codex_tasks_check ON wx_codex_tasks(next_check);
            ''')

    def configuration(self, binding):
        inventory = self.inventory.load()
        policy = Grants(self.grants, {binding.chat_id}).load()
        devices = {device['id']: device for device in inventory['devices']}
        grants = {grant['device_id']: grant for grant in policy['grants']}
        for device_id, grant in grants.items():
            device = devices.get(device_id)
            operations = set(grant['capabilities'])
            workspaces = set(grant.get('task_workspaces', ()))
            if (device is None or not operations <= OPERATION_SCOPES.keys()
                    or 'file_roots' in grant or 'codex_workspaces' in grant
                    or bool(workspaces) != bool(operations & TASK_OPERATIONS.keys())
                    or not workspaces <= device.get('tasks', {}).get('workspaces', {}).keys()
                    or (operations & {'tasks.submit', 'tasks.cancel'} and 'tasks.read' not in operations)):
                raise Fault('weixin_device_grants_invalid', 403)
        return inventory, policy, grants

    def check_configuration(self, binding, configuration):
        if self.channel.binding() != binding or self.configuration(binding) != configuration:
            raise Fault('weixin_device_authorization_changed', 403)

    @staticmethod
    def target(configuration, selector, operation, workspace=None):
        inventory, _, grants = configuration
        device = resolve_device([d for d in inventory['devices'] if d['id'] in grants], selector)
        grant = grants[device['id']]
        workspaces = grant.get('task_workspaces', [])
        if operation not in grant['capabilities'] or (workspace is not None and workspace not in workspaces):
            raise Fault('weixin_device_capability_denied', 403)
        return inventory, device, workspaces

    @staticmethod
    def public_devices(configuration, scopes):
        inventory, _, grants = configuration
        result = []
        for device in inventory['devices']:
            capabilities = [op for op in grants.get(device['id'], {}).get('capabilities', [])
                            if OPERATION_SCOPES[op] in scopes
                            and (op not in ('tasks.submit', 'tasks.cancel') or TASK_READ in scopes)]
            if capabilities:
                result.append(public_device(device, capabilities))
        return result

    def available(self, binding, scopes):
        try:
            return self.public_devices(self.configuration(binding), scopes)
        except Fault:
            return []

    @staticmethod
    def route_digest(inventory, device):
        return digest([inventory['ssh_executable'], inventory['known_hosts_file'], device])

    def source(self, c, args, binding):
        turn = self.channel.turn_for_call(c, args, binding.principal)
        if turn['generation'] != binding.generation or not turn['user_text'].strip():
            raise Fault('weixin_task_requires_owner_text', 403)
        return turn

    @staticmethod
    def job(c, binding, job_id):
        if not isinstance(job_id, str) or not JOB.fullmatch(job_id):
            raise Fault('weixin_invalid_task_id')
        row = c.execute('SELECT j.* FROM wx_codex_tasks j JOIN wx_incoming i ON i.id=j.source_id '
                        'WHERE j.id=? AND j.chat_id=? AND i.generation=?',
                        (job_id, binding.chat_id, binding.generation)).fetchone()
        if row is None:
            raise Fault('weixin_task_not_found', 404)
        return row

    @staticmethod
    def view(row):
        return {k: row[k] for k in ('id', 'device_id', 'workspace_id', 'state', 'created_at', 'deadline',
                                    'observed_at', 'error_code')} | {
            'kind': KIND, 'task': json.loads(row['result']) if row['result'] else None,
            'result_is_untrusted': True, 'automatic_weixin_completion_reply': False}

    def record(self, row, result):
        if (result['job_id'] != row['id'] or result['fingerprint'] != row['fingerprint']
                or result['workspace_id'] != row['workspace_id'] or result['kind'] != KIND
                or result['deadline'] > row['deadline'] or result.get('parent_job_id') is not None
                or result.get('workspace_mode', 'new_task') != 'new_task'):
            raise Fault('weixin_task_identity_mismatch', 502)
        state = result['state']
        if state in {'accepted', 'running'} and result['cancel_requested']:
            state = 'cancel_requested'
        pending = state not in TERMINAL or not result['process_exited']
        now = time.time()
        with self.db.connect() as c:
            c.execute('UPDATE wx_codex_tasks SET state=?,result=?,observed_at=?,error_code=NULL,next_check=? WHERE id=?',
                      (state, canonical(result), now, now + 5 if pending else row['deadline'] + 121, row['id']))

    def record_error(self, row, code, state=None):
        with self.db.connect() as c:
            c.execute('UPDATE wx_codex_tasks SET state=COALESCE(?,state),error_code=?,next_check=? WHERE id=?',
                      (state, code, row['deadline'] + 121 if state == 'failed' else time.time() + 5, row['id']))

    def observe(self, row, configuration, operation, *, lease_until=None):
        inventory, device, _ = self.target(configuration, row['device_id'], operation, row['workspace_id'])
        if self.route_digest(inventory, device) != row['route_digest']:
            raise Fault('weixin_task_route_changed', 403)
        payload = {'job_id': row['id']}
        if lease_until is not None:
            payload['lease_until'] = lease_until
        try:
            result = self.transport.task(inventory, device, operation, payload)['result']
            self.record(row, result)
        except Fault as exc:
            self.record_error(row, exc.code)

    def submit(self, args, binding, configuration, token_digest, required):
        request_id = identifier(args['request_id'])
        instruction, timeout = args['instruction'], args.get('timeout_seconds', 300)
        workspace = args['workspace_id']
        if (not isinstance(instruction, str) or not instruction.strip() or len(instruction) > 8000 or '\x00' in instruction
                or type(timeout) is not int or not 30 <= timeout <= 600
                or not isinstance(workspace, str) or not DEVICE_ID.fullmatch(workspace)):
            raise Fault('weixin_invalid_task_arguments')
        inventory, device, _ = self.target(configuration, args['device'], 'tasks.submit', workspace)
        self.target(configuration, device['id'], 'tasks.read', workspace)
        content_hash = digest([device['id'], workspace, instruction.strip()])
        with self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            source = self.source(c, args, binding)
            fingerprint = digest([binding.chat_id, source['incoming_id'], content_hash, timeout])
            original_expiry = self.channel.grant_expiry(c, token_digest, required)
            old = c.execute('SELECT * FROM wx_codex_tasks WHERE chat_id=? AND request_id=?',
                            (binding.chat_id, request_id)).fetchone()
            if old:
                if old['fingerprint'] != fingerprint:
                    raise Fault('weixin_task_request_conflict', 409)
                self.target(configuration, old['device_id'], 'tasks.read', old['workspace_id'])
                if self.route_digest(inventory, device) != old['route_digest']:
                    raise Fault('weixin_task_route_changed', 403)
                return self.view(old) | {'replayed': True}
            self.channel.check_open_turn(source)
            if c.execute('SELECT 1 FROM wx_codex_tasks WHERE source_id=? AND content_hash=?',
                         (source['incoming_id'], content_hash)).fetchone():
                raise Fault('weixin_task_duplicate_source', 409)
            now = time.time()
            deadline = limit_policy_deadline(configuration[1]['expires_at'], now + timeout, original_expiry)
            if deadline - now < 30:
                raise Fault('weixin_task_grant_too_short', 403)
            job_id = 'sshtask_' + secrets.token_hex(16)
            c.execute("""INSERT INTO wx_codex_tasks(
                          id,chat_id,source_id,turn_id,request_id,fingerprint,content_hash,device_id,workspace_id,
                          state,created_at,deadline,token_digest,route_digest,next_check)
                         VALUES(?,?,?,?,?,?,?,?,?,'submitting',?,?,?,?,?)""",
                      (job_id, binding.chat_id, source['incoming_id'], source['id'], request_id, fingerprint,
                       content_hash, device['id'], workspace, now, deadline, token_digest,
                       self.route_digest(inventory, device), now + 5))
            row = self.job(c, binding, job_id)
        try:
            self.check_configuration(binding, configuration)
            with self.db.connect() as c:
                self.channel.grant_expiry(c, token_digest, required)
                self.channel.check_open_turn(self.source(c, args, binding))
        except (Fault, ValueError, OSError):
            self.record_error(row, 'weixin_task_authorization_changed_before_submit', 'failed')
            raise
        try:
            result = self.transport.task(inventory, device, 'tasks.submit',
                {'job_id': job_id, 'workspace_id': workspace, 'kind': KIND, 'instruction': instruction,
                 'fingerprint': fingerprint, 'deadline': deadline, 'lease_until': min(now + 60, deadline)})['result']
            self.record(row, result)
        except Fault as exc:
            # This explicit endpoint refusal occurs before dispatch. A timeout or lost reply is ambiguous.
            state = 'failed' if exc.code == 'ssh_task_device_busy' else 'needs_review'
            self.record_error(row, exc.code, state)
        self.check_configuration(binding, configuration)
        with self.db.connect() as c:
            self.channel.grant_expiry(c, token_digest, required)
            return self.view(self.job(c, binding, job_id)) | {'replayed': False}

    def call(self, name, args, binding, scopes, bearer, definition, required):
        schema = definition['inputSchema']
        fields(args, set(schema['required']), set(schema['properties']) - set(schema['required']))
        configuration = self.configuration(binding)
        token_digest = self.channel.bearer_digest(bearer)
        if name == 'list_weixin_devices':
            return {'devices': self.public_devices(configuration, scopes)}
        if name == 'query_weixin_device':
            operation = args['operation']
            if not isinstance(operation, str) or operation not in PROBES:
                raise Fault('weixin_device_operation_denied', 403)
            inventory, device, _ = self.target(configuration, args['device'], operation)
            sample = self.transport.query(inventory, device, operation)
            self.check_configuration(binding, configuration)
            with self.db.connect() as c:
                self.channel.grant_expiry(c, token_digest, required)
            return {'device': public_device(device, {operation}) | {'connection_status': 'connected'}, 'sample': sample}
        if name == 'list_weixin_task_workspaces':
            inventory, device, workspace_ids = self.target(configuration, args['device'], 'tasks.workspaces.list')
            sample = self.transport.task(inventory, device, 'tasks.workspaces.list', {'workspace_ids': workspace_ids})
            self.check_configuration(binding, configuration)
            with self.db.connect() as c:
                self.channel.grant_expiry(c, token_digest, required)
            sample['result']['workspaces'] = [workspace | {'kinds': [KIND]} for workspace in sample['result']['workspaces']
                                               if KIND in workspace['kinds']]
            return {'device': public_device(device, {'tasks.workspaces.list'}) | {'connection_status': 'connected'},
                    'sample': sample}
        with self.lock:
            self.check_configuration(binding, configuration)
            if name == 'start_weixin_codex_task':
                return self.submit(args, binding, configuration, token_digest, required)
            cancel = name == 'cancel_weixin_codex_task'
            with self.db.connect() as c:
                self.channel.grant_expiry(c, token_digest, required)
                row = self.job(c, binding, args['job_id'])
                self.target(configuration, row['device_id'], 'tasks.read', row['workspace_id'])
                if cancel:
                    self.target(configuration, row['device_id'], 'tasks.cancel', row['workspace_id'])
                    self.channel.check_open_turn(self.source(c, args, binding))
            if row['state'] != 'failed' or row['result'] is not None:
                self.observe(row, configuration, 'tasks.cancel' if cancel else 'tasks.read')
            self.check_configuration(binding, configuration)
            with self.db.connect() as c:
                self.channel.grant_expiry(c, token_digest, required)
                return self.view(self.job(c, binding, row['id']))

    def poll_once(self):
        now = time.time()
        try:
            binding = self.channel.binding()
            configuration = self.configuration(binding)
        except (Fault, ValueError, OSError):
            return
        with self.db.connect() as c:
            jobs = c.execute('SELECT id FROM wx_codex_tasks WHERE chat_id=? AND next_check<=? AND deadline>=? '
                             'ORDER BY next_check LIMIT 4', (binding.chat_id, now, now - 120)).fetchall()
        for job in jobs:
            with self.lock, self.db.connect() as c:
                row = self.job(c, binding, job['id'])
                if row['next_check'] > time.time():
                    continue
                lease = None
                try:
                    self.check_configuration(binding, configuration)
                    if row['deadline'] > time.time() and row['state'] in {'accepted', 'running'}:
                        try:
                            self.target(configuration, row['device_id'], 'tasks.submit', row['workspace_id'])
                            expiry = self.channel.grant_expiry(c, row['token_digest'], EXECUTION_SCOPES)
                            lease = limit_policy_deadline(configuration[1]['expires_at'], expiry, row['deadline'], time.time() + 60)
                        except Fault:
                            pass
                    self.observe(row, configuration, 'tasks.read', lease_until=lease)
                except Fault as exc:
                    self.record_error(row, exc.code)
