"""Default-off original-Dot -> existing Codex CLI bridge and completion ledger.

SSH only runs an operator-pinned command. There is no model in this service,
no fake QQ inbound/turn, and no inferred completion from a process timestamp.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import copy
from datetime import datetime, timezone
from pathlib import Path

from dot4qq_connect.common import Fault
from dot4qq_core.codex_endpoint import REQUEST, TERMINAL, check_fields, uuid_value
from dot4qq_core.codex_rpc import CodexRPC
from dot4qq_core.result_files import RESULT_TOOLS, RESULT_TOOL_SCOPES

READ = 'codex.tasks.read'
CONTINUE = 'codex.tasks.continue'
EVENT = 'codex.task.finished'
JOB = re.compile(r'^codexjob_[0-9a-f]{32}$')


def tool(name, description, extra, required=(), scopes=(READ,), read_only=True):
    props = {'chat_id': {'type': 'string', 'minLength': 1, 'maxLength': 80}, **extra}
    return {'name': name, 'description': description,
        'inputSchema': {'type': 'object', 'properties': props,
            'required': ['chat_id', *required], 'additionalProperties': False},
        'securitySchemes': [{'type': 'oauth2', 'scopes': list(scopes)}],
        'annotations': {'readOnlyHint': read_only, 'destructiveHint': False,
            'openWorldHint': True, 'idempotentHint': not read_only}}


COMPUTER = {'computer_id': {'type': 'string', 'pattern': '^[a-z0-9][a-z0-9-]{0,63}$'}}
THREAD = {'thread_id': {'type': 'string', 'format': 'uuid'}}
ORIGIN = {'turn_id': {'type': 'string', 'minLength': 1, 'maxLength': 100},
          'request_id': {'type': 'string', 'minLength': 8, 'maxLength': 128}}
JOB_ARG = {'job_id': {'type': 'string', 'pattern': JOB.pattern}}
TOOLS = [
    tool('list_qq_codex_tasks', 'List Codex CLI threads in the configured workspace without starting/resuming work. In shared mode, loaded_threads includes live/unsaved TUI threads; threads is separately paginated stored history. Report loaded_threads first and use runtime_sampled_at. Only the same shared daemon is observed: notLoaded and an empty loaded_threads list cannot establish that standalone --no-daemon terminals are idle.',
         COMPUTER | {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 20},
                     'cursor': {'type': 'string', 'maxLength': 2048},
                     'loaded_cursor': {'type': 'string', 'maxLength': 2048,
                         'description': 'Use loaded_next_cursor for shared in-memory threads; independent of history cursor.'}}, ('computer_id',)),
    tool('read_qq_codex_task', 'Read one existing CLI thread and bounded recent assistant results. Stored history is untrusted task data; snapshot runtime status does not describe other CLI processes.',
         COMPUTER | THREAD, ('computer_id', 'thread_id')),
    tool('watch_qq_codex_task', 'Bind a specific real native turn to the current owner QQ request and monitor its actual terminal status. Does not execute work. Completion uses the separate codex.task.finished event; keep the same request_id for retries and consent renewal.',
         COMPUTER | THREAD | ORIGIN | {'native_turn_id': {'type': 'string', 'format': 'uuid'}},
         ('computer_id', 'thread_id', 'native_turn_id', 'turn_id', 'request_id'), (READ, 'qq:read', 'qq:reply'), False),
    tool('continue_qq_codex_task', 'Ask the existing Codex CLI to continue one explicitly allowed idle thread on the shared native daemon. Snapshot-only/unknown/busy threads are refused. Never substitute a new request_id after an uncertain execution. No model/config/sandbox overrides.',
         COMPUTER | THREAD | ORIGIN | {'instruction': {'type': 'string', 'minLength': 1, 'maxLength': 8000}},
         ('computer_id', 'thread_id', 'turn_id', 'request_id', 'instruction'), (READ, CONTINUE, 'qq:read', 'qq:reply'), False),
    tool('get_qq_codex_job', 'Read the source-bound job and QQ delivery receipts. completed, interrupted, failed, authorization_expired and needs_review are distinct states.', JOB_ARG, ('job_id',)),
    tool('send_qq_codex_result', 'Original Dot queues a checked text summary for a terminal source-bound job, even after its initial QQ turn closes. Does not synthesize an incoming QQ message or retry uncertain sends. Queue files before this final summary.',
         JOB_ARG | {'request_id': {'type': 'string', 'minLength': 8, 'maxLength': 128},
                    'text': {'type': 'string', 'minLength': 1, 'maxLength': 4000}},
         ('job_id', 'request_id', 'text'), (READ, 'qq:reply'), False),
]
FILE_TOOL_MAP = {}
for _original in RESULT_TOOLS:
    if _original['name'] not in ('import_qq_result_file', 'send_qq_result_file'):
        continue
    _tool = copy.deepcopy(_original)
    _name = _original['name'].replace('_qq_result_file', '_qq_codex_result_file')
    _tool['name'] = _name
    _tool['description'] = (
        'Import a real host file reference (PNG/DOCX/PPTX/MD/TXT, max 4 MiB) for a terminal QQ-bound Codex job. '
        'Does not send to QQ. Requires the actual host file parameter and existing result permissions. '
        'Use job_id after the original QQ turn closes; reuse request_id after uncertainty.'
        if _original['name'] == 'import_qq_result_file' else
        'Queue an imported managed result file for the original owner chat of a terminal Codex job. '
        'Use job_id after the original QQ turn closes. queued does not mean sent; check get_qq_result_export. '
        'Queue all files before send_qq_codex_result; never resend needs_review with another request_id.')
    _tool['inputSchema']['properties'].pop('turn_id')
    _tool['inputSchema']['properties'].update(JOB_ARG)
    _tool['inputSchema']['required'] = ['job_id' if k == 'turn_id' else k for k in _tool['inputSchema']['required']]
    _tool['securitySchemes'] = [{'type': 'oauth2', 'scopes': [READ, 'qq:reply', RESULT_TOOL_SCOPES[_original['name']]]}]
    TOOLS.append(_tool)
    FILE_TOOL_MAP[_name] = _original['name']
TOOL_MAP = {t['name']: t for t in TOOLS}
EVENT_DEF = {'name': EVENT,
    'description': 'An explicitly QQ-bound Codex CLI turn reached completed, interrupted or failed. Read get_qq_codex_job; original Dot checks the result and sends it with send_qq_codex_result. Do not prepare a fake QQ turn.',
    'delivery': ['webhook'], 'inputSchema': {'type': 'object', 'properties': {
        'chat_id': {'type': 'string'}}, 'required': ['chat_id'], 'additionalProperties': False},
    'payloadSchema': {'type': 'object', 'properties': {
        'chat_id': {'type': 'string'}, 'job_id': {'type': 'string'},
        'computer_id': {'type': 'string'}, 'thread_id': {'type': 'string'},
        'native_turn_id': {'type': 'string'}, 'status': {'type': 'string', 'enum': sorted(TERMINAL)}},
        'required': ['chat_id', 'job_id', 'computer_id', 'thread_id', 'native_turn_id', 'status'],
        'additionalProperties': False}}


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def sha(data):
    return hashlib.sha256(data.encode()).hexdigest()


class CodexBridge:
    def __init__(self, cfg, db, *, clock=time.time, rpc_factory=CodexRPC):
        self.cfg, self.db, self.clock, self.rpc_factory = cfg, db, clock, rpc_factory
        self.enabled = os.getenv('DOT4QQ_CODEX_ENABLED', '0') == '1'
        self.policy_path = Path(os.getenv('DOT4QQ_CODEX_POLICY', ''))
        self.scopes = frozenset({READ, CONTINUE}) if self.enabled else frozenset()
        self.guard = threading.RLock()
        self.clients = {}
        self.chat = None
        self.extensions = None
        self.disabled_reason = None
        if os.getenv('DOT4QQ_CODEX_ENABLED', '0') not in ('0', '1'):
            self.disabled_reason = 'codex_invalid_feature_flag'
        if self.enabled:
            try:
                self.policy()
            except Fault as exc:
                self.enabled = False
                self.disabled_reason = exc.code
                self.scopes = frozenset()
        with db.connect() as c:
            c.executescript('''
                CREATE TABLE IF NOT EXISTS q4_codex_jobs (
                    id TEXT PRIMARY KEY, principal TEXT NOT NULL, chat_id TEXT NOT NULL,
                    source_id TEXT NOT NULL REFERENCES incoming(id), source_turn_id TEXT NOT NULL,
                    request_id TEXT NOT NULL, fingerprint TEXT NOT NULL, computer_id TEXT NOT NULL,
                    thread_id TEXT NOT NULL, native_turn_id TEXT, state TEXT NOT NULL,
                    native_status TEXT, result TEXT, token_hash TEXT NOT NULL,
                    created_at REAL NOT NULL, expires_at REAL NOT NULL, next_check REAL NOT NULL,
                    finished_at REAL, UNIQUE(principal,chat_id,request_id));
                CREATE TABLE IF NOT EXISTS q4_codex_messages (
                    reply_id TEXT PRIMARY KEY, job_id TEXT NOT NULL UNIQUE REFERENCES q4_codex_jobs(id),
                    request_id TEXT NOT NULL, fingerprint TEXT NOT NULL, text TEXT NOT NULL,
                    state TEXT NOT NULL, token_hash TEXT NOT NULL, created_at REAL NOT NULL,
                    expires_at REAL NOT NULL, claim_hash TEXT, claimed_at REAL,
                    qq_message_id TEXT, ack_hash TEXT, acked_at REAL);
            ''')

    def policy(self):
        try:
            if self.policy_path.is_symlink() or self.policy_path.stat().st_size > 32768:
                raise ValueError()
            p = json.loads(self.policy_path.read_text(encoding='utf-8'))
            check_fields(p, {'version', 'principal_id', 'allowed_chats', 'expires_at', 'continue_enabled', 'computers'},
                         {'computer_profiles'})
            if (p['version'] != 1 or p['principal_id'] != 'oauth:owner'
                    or type(p['expires_at']) is not int or p['expires_at'] <= self.clock()
                    or type(p['continue_enabled']) is not bool
                    or not isinstance(p['allowed_chats'], list) or not p['allowed_chats']
                    or not set(p['allowed_chats']) <= self.cfg.chat_ids
                    or not isinstance(p['computers'], dict) or not 1 <= len(p['computers']) <= 8):
                raise ValueError()
            for name, argv in p['computers'].items():
                if (not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', name)
                        or not isinstance(argv, list) or not 3 <= len(argv) <= 40
                        or not all(isinstance(a, str) and a and '\x00' not in a for a in argv)
                        or not Path(argv[0]).is_absolute()):
                    raise ValueError()
            profiles = p.get('computer_profiles', {})
            if not isinstance(profiles, dict) or profiles.keys() - p['computers'].keys():
                raise ValueError()
            limits = {'display_name': 80, 'hostname': 253, 'os': 120, 'model': 160}
            for profile in profiles.values():
                if (not isinstance(profile, dict) or 'display_name' not in profile
                        or profile.keys() - limits.keys()):
                    raise ValueError()
                for key, value in profile.items():
                    if (not isinstance(value, str) or not 1 <= len(value) <= limits[key]
                            or value.strip() != value or not value.isprintable()):
                        raise ValueError()
            return p
        except (OSError, ValueError, TypeError, KeyError, Fault) as exc:
            raise Fault('codex_policy_unavailable', 403) from exc

    @staticmethod
    def computer_profile(policy, computer_id):
        return {'computer_id': computer_id, 'display_name': computer_id,
                **policy.get('computer_profiles', {}).get(computer_id, {})}

    def authorize(self, principal, scopes, chat_id, required=(READ,)):
        if not self.enabled:
            raise Fault('codex_bridge_disabled', 403)
        p = self.policy()
        if principal != p['principal_id'] or chat_id not in p['allowed_chats']:
            raise Fault('codex_owner_chat_denied', 403)
        if not set(required) <= set(scopes):
            raise Fault('codex_oauth_scope_required', 403)
        return p

    def tools(self, principal):
        if not self.enabled:
            return []
        try:
            p = self.policy()
            if principal != p['principal_id']:
                return []
            tools = copy.deepcopy([t for t in TOOLS
                if p['continue_enabled'] or t['name'] != 'continue_qq_codex_task'])
            labels = []
            for computer_id in sorted(p['computers']):
                profile = self.computer_profile(p, computer_id)
                detail = '; '.join(profile[key] for key in ('display_name', 'hostname', 'os', 'model')
                                   if profile.get(key))
                labels.append(computer_id + ': ' + detail)
            for definition in tools:
                computer = definition['inputSchema']['properties'].get('computer_id')
                if computer is not None:
                    computer['enum'] = sorted(p['computers'])
                    computer['description'] = (
                        'CLI computer ID from the current server policy. Choose an enum value; '
                        'match the owner request to the device name/hostname below. '
                        'Use the display_name in replies. No Connect lookup is required. '
                        'These configured labels do not indicate live status or grant access.\n'
                        + '\n'.join(labels))
            return tools
        except Fault:
            return []

    def remote(self, computer, method, args):
        p = self.policy()
        if computer not in p['computers']:
            raise Fault('codex_computer_denied', 403)
        argv = p['computers'][computer]
        with self.guard:
            old = self.clients.get(computer)
            if old is not None and old[0] != argv:
                old[1].close()
                self.clients.pop(computer)
            # A recovered SSH relay does not revive its old RPC stream. Only
            # these fixed read operations may be retried after a closed stream;
            # turn execution must retain its existing uncertainty/journal rules.
            for attempt in range(2):
                if computer not in self.clients:
                    self.clients[computer] = (argv, self.rpc_factory(argv, timeout=25, initialize=False))
                try:
                    return self.clients[computer][1].call(method, args)
                except Fault as exc:
                    self.clients.pop(computer)[1].close()
                    if (attempt or exc.code != 'codex_connection_closed'
                            or method not in ('threads/list', 'threads/read', 'turns/read')):
                        raise
                    # Respect a policy change/revocation between the two reads.
                    if self.policy()['computers'].get(computer) != argv:
                        raise Fault('codex_policy_changed', 403)

    def _grant(self, c, digest, required=(READ, 'qq:reply')):
        row = c.execute('SELECT * FROM oauth_access WHERE digest=?', (digest,)).fetchone()
        if (row is None or row['expires_at'] <= self.clock()
                or row['resource'] != self.cfg.oauth_base_url + '/mcp'
                or not set(required) <= set(row['scopes'].split())):
            raise Fault('codex_job_authorization_expired', 403)
        return row

    def _job(self, c, principal, chat_id, job_id):
        if not isinstance(job_id, str) or JOB.fullmatch(job_id) is None:
            raise Fault('codex_invalid_job_id', 400)
        row = c.execute('SELECT * FROM q4_codex_jobs WHERE id=? AND principal=? AND chat_id=?',
                        (job_id, principal, chat_id)).fetchone()
        if row is None:
            raise Fault('codex_job_not_found', 404)
        return row

    def _source(self, c, args, principal):
        turn = c.execute('SELECT * FROM q4_turns WHERE id=? AND principal=? AND chat_id=?',
                         (args['turn_id'], principal, args['chat_id'])).fetchone()
        if turn is None or turn['state'] != 'open' or turn['expires_at'] <= self.clock():
            raise Fault('codex_active_owner_turn_required', 403)
        rows = c.execute('''SELECT i.id,i.sender_id,i.chat_id FROM q4_turn_items x
            JOIN incoming i ON i.id=x.incoming_id WHERE x.turn_id=? ORDER BY i.received_at,i.id''',
            (turn['id'],)).fetchall()
        owner = os.getenv('DOT4QQ_QQ_OWNER_ID', '')
        if not rows or any(r['sender_id'] != owner or r['chat_id'] != args['chat_id'] for r in rows):
            raise Fault('codex_owner_source_required', 403)
        return rows[0]['id']

    def view(self, row, c):
        out = {k: row[k] for k in ('id', 'computer_id', 'thread_id', 'native_turn_id', 'state',
            'native_status', 'created_at', 'expires_at', 'finished_at')}
        out['computer'] = self.computer_profile(self.policy(), row['computer_id'])
        out['result'] = json.loads(row['result']) if row['result'] else None
        out['result_is_untrusted_task_data'] = True
        source = c.execute('SELECT text FROM incoming WHERE id=?', (row['source_id'],)).fetchone()
        out['source_request'] = source['text'][:4000] if source else ''
        out['source_request_is_untrusted_data'] = True
        sources = c.execute('''SELECT i.message_id,i.text FROM q4_turn_items x JOIN incoming i ON i.id=x.incoming_id
            WHERE x.turn_id=? ORDER BY i.received_at,i.id LIMIT 6''', (row['source_turn_id'],)).fetchall()
        budget, out['source_messages'] = 8000, []
        for source in sources:
            content = source['text'][:budget]
            out['source_messages'].append({'message_id': source['message_id'], 'text': content})
            budget -= len(content)
            if budget <= 0:break
        message = c.execute('SELECT reply_id,state,qq_message_id FROM q4_codex_messages WHERE job_id=?', (row['id'],)).fetchone()
        out['qq_delivery'] = dict(message) if message else None
        out['completion_subscription_present'] = c.execute(
            'SELECT 1 FROM subscriptions WHERE principal=? AND name=? AND arguments=? AND expires_at>?',
            (row['principal'], EVENT, canonical({'chat_id': row['chat_id']}), self.clock())).fetchone() is not None
        return out

    def call(self, name, args, principal, scopes, bearer):
        definition = TOOL_MAP[name]
        check_fields(args, set(definition['inputSchema']['required']),
                     set(definition['inputSchema']['properties']) - set(definition['inputSchema']['required']))
        required = definition['securitySchemes'][0]['scopes']
        policy = self.authorize(principal, scopes, args['chat_id'], required)
        if 'thread_id' in args:
            uuid_value(args['thread_id'])
        if 'computer_id' in args and not isinstance(args['computer_id'], str):
            raise Fault('codex_computer_denied', 403)
        if 'request_id' in args and (not isinstance(args['request_id'], str) or REQUEST.fullmatch(args['request_id']) is None):
            raise Fault('codex_invalid_request_id', 400)
        if name == 'list_qq_codex_tasks':
            result = self.remote(args['computer_id'], 'threads/list', {k: args[k] for k in ('limit', 'cursor', 'loaded_cursor') if k in args})
            return result | {'computer': self.computer_profile(policy, args['computer_id'])}
        if name == 'read_qq_codex_task':
            result = self.remote(args['computer_id'], 'threads/read', {'thread_id': args['thread_id']})
            return result | {'computer': self.computer_profile(policy, args['computer_id'])}
        if name == 'get_qq_codex_job':
            with self.db.connect() as c:
                return self.view(self._job(c, principal, args['chat_id'], args['job_id']), c)
        if name == 'send_qq_codex_result':
            return self._send(args, principal, bearer)
        if name in FILE_TOOL_MAP:
            return self._file(name, args, principal, scopes, bearer)
        continuation = name == 'continue_qq_codex_task'
        if continuation and not policy['continue_enabled']:
            raise Fault('codex_continue_disabled', 403)
        if continuation and (not isinstance(args['instruction'], str) or not 1 <= len(args['instruction'].strip()) <= 8000):
            raise Fault('codex_invalid_instruction', 400)
        if not continuation:
            uuid_value(args['native_turn_id'])
        fingerprint = sha(canonical(args))
        token_hash = sha(bearer or '')
        with self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            grant = self._grant(c, token_hash, required)
            old = c.execute('SELECT * FROM q4_codex_jobs WHERE principal=? AND chat_id=? AND request_id=?',
                            (principal, args['chat_id'], args['request_id'])).fetchone()
            if old:
                if old['fingerprint'] != fingerprint:
                    raise Fault('codex_request_conflict', 409)
                c.execute('UPDATE q4_codex_jobs SET token_hash=?,expires_at=?,state=CASE WHEN state IN (\'authorization_expired\',\'watch_unavailable\') THEN \'watching\' ELSE state END WHERE id=?',
                          (token_hash, min(policy['expires_at'], grant['expires_at']), old['id']))
                return self.view(self._job(c, principal, args['chat_id'], old['id']), c)
            source = self._source(c, args, principal)
            if c.execute("SELECT COUNT(*) FROM q4_codex_jobs WHERE state IN ('submitting','watching')").fetchone()[0] >= 32:
                raise Fault('codex_job_queue_full', 429)
            job_id = 'codexjob_' + secrets.token_hex(16)
            now = self.clock()
            c.execute('''INSERT INTO q4_codex_jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (job_id, principal, args['chat_id'], source, args['turn_id'], args['request_id'], fingerprint,
                 args['computer_id'], args['thread_id'], args.get('native_turn_id'),
                 'submitting', None, None, token_hash, now, min(policy['expires_at'], grant['expires_at']), now, None))
        try:
            if continuation:
                result = self.remote(args['computer_id'], 'threads/continue', {
                    'thread_id': args['thread_id'], 'request_id': job_id, 'instruction': args['instruction']})
                native = result.get('native_turn_id')
                state = 'watching' if result.get('state') == 'accepted' and native else 'needs_review'
            else:
                result = self.remote(args['computer_id'], 'turns/read', {
                    'thread_id': args['thread_id'], 'native_turn_id': args['native_turn_id']})
                native, state = args['native_turn_id'], 'watching'
        except Fault:
            with self.db.connect() as c:
                c.execute("UPDATE q4_codex_jobs SET state=? WHERE id=?",
                          ('needs_review' if continuation else 'watch_unavailable', job_id))
            raise
        with self.db.connect() as c:
            c.execute('UPDATE q4_codex_jobs SET native_turn_id=?,state=? WHERE id=?', (native, state, job_id))
            return self.view(self._job(c, principal, args['chat_id'], job_id), c)

    def poll_once(self):
        if not self.enabled:
            return
        try:
            policy = self.policy()
        except Fault:
            return
        with self.db.connect() as c:
            c.execute("UPDATE q4_codex_jobs SET state='needs_review' WHERE state='submitting' AND created_at<?", (self.clock() - 60,))
            rows = c.execute("SELECT * FROM q4_codex_jobs WHERE state='watching' AND next_check<=? ORDER BY next_check LIMIT 2", (self.clock(),)).fetchall()
        for row in rows:
            with self.db.connect() as c:
                try:
                    self._grant(c, row['token_hash'])
                    if row['expires_at'] <= self.clock() or row['chat_id'] not in policy['allowed_chats']:
                        raise Fault('codex_job_authorization_expired', 403)
                except Fault:
                    c.execute("UPDATE q4_codex_jobs SET state='authorization_expired' WHERE id=?", (row['id'],))
                    continue
                c.execute('UPDATE q4_codex_jobs SET next_check=? WHERE id=?', (self.clock() + 15, row['id']))
            try:
                result = self.remote(row['computer_id'], 'turns/read', {
                    'thread_id': row['thread_id'], 'native_turn_id': row['native_turn_id']})
            except Fault:
                continue  # Read-only observation can be retried; execution cannot.
            native = result.get('turn', {})
            if native.get('native_turn_id') != row['native_turn_id'] or native.get('status') not in TERMINAL:
                continue
            with self.db.connect() as c:
                self._grant(c, row['token_hash'])
                self.policy()
                c.execute("UPDATE q4_codex_jobs SET state=?,native_status=?,result=?,finished_at=? WHERE id=? AND state='watching'",
                    (native['status'], native['status'], canonical(native), self.clock(), row['id']))
        self.enqueue_completions()

    def enqueue_completions(self):
        policy = self.policy()
        with self.db.connect() as c:
            rows = c.execute("SELECT * FROM q4_codex_jobs WHERE state IN ('completed','interrupted','failed') ORDER BY finished_at LIMIT 128").fetchall()
            for row in rows:
                try:
                    self._grant(c, row['token_hash'])
                except Fault:
                    continue
                if row['chat_id'] not in policy['allowed_chats'] or row['expires_at'] <= self.clock():
                    continue
                subs = c.execute('SELECT * FROM subscriptions WHERE principal=? AND name=? AND arguments=? AND expires_at>?',
                    (row['principal'], EVENT, canonical({'chat_id': row['chat_id']}), self.clock())).fetchall()
                event_id = 'codexfinish_' + row['id'][9:]
                body = canonical({'eventId': event_id, 'name': EVENT,
                    'timestamp': datetime.fromtimestamp(row['finished_at'], timezone.utc).isoformat().replace('+00:00', 'Z'),
                    'data': {'chat_id': row['chat_id'], 'job_id': row['id'], 'computer_id': row['computer_id'],
                        'thread_id': row['thread_id'], 'native_turn_id': row['native_turn_id'], 'status': row['native_status']}, 'cursor': None})
                for sub in subs:
                    c.execute('INSERT OR IGNORE INTO deliveries(subscription_id,event_id,body) VALUES(?,?,?)', (sub['id'], event_id, body))

    def can_deliver_event(self, principal, event_id):
        if not event_id.startswith('codexfinish_'):
            return True
        try:
            policy = self.policy()
            if not self.enabled or principal != policy['principal_id']:
                return False
            with self.db.connect() as c:
                row = c.execute('SELECT * FROM q4_codex_jobs WHERE id=? AND principal=?',
                    ('codexjob_' + event_id[len('codexfinish_'):], principal)).fetchone()
                if row is None or row['chat_id'] not in policy['allowed_chats'] or row['expires_at'] <= self.clock():
                    return False
                self._grant(c, row['token_hash'])
                return row['state'] in TERMINAL
        except Fault:
            return False

    def _send(self, args, principal, bearer):
        if not isinstance(args['text'], str) or not 1 <= len(args['text'].strip()) <= 4000:
            raise Fault('codex_invalid_result_text', 400)
        fingerprint = sha(canonical(args))
        with self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            job = self._job(c, principal, args['chat_id'], args['job_id'])
            if job['state'] not in TERMINAL:
                raise Fault('codex_terminal_job_required', 409)
            grant = self._grant(c, sha(bearer or ''))
            old = c.execute('SELECT * FROM q4_codex_messages WHERE job_id=?', (job['id'],)).fetchone()
            if old:
                if old['fingerprint'] != fingerprint:
                    raise Fault('codex_result_already_queued', 409)
                return self.message_view(old) | {'replayed': True}
            if c.execute("SELECT COUNT(*) FROM q4_codex_messages WHERE state IN ('queued','sending')").fetchone()[0] >= 32:
                raise Fault('codex_result_queue_full', 429)
            c.execute('INSERT INTO q4_codex_messages VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                ('taskreply_' + secrets.token_hex(16), job['id'], args['request_id'], fingerprint, args['text'],
                 'queued', sha(bearer), self.clock(), min(self.clock() + 300, grant['expires_at'], self.policy()['expires_at']), None, None, None, None, None))
            out = self.message_view(c.execute('SELECT * FROM q4_codex_messages WHERE job_id=?', (job['id'],)).fetchone())
        if self.chat:
            self.chat.notify(self.chat.outgoing)
        return out

    def authorize_file_source(self, principal, chat_id, job_id):
        policy = self.authorize(principal, {READ}, chat_id)
        with self.db.connect() as c:
            job = self._job(c, principal, chat_id, job_id)
            if job['state'] not in TERMINAL or job['expires_at'] <= self.clock():
                raise Fault('codex_terminal_job_required', 403)
            self._grant(c, job['token_hash'])
            if chat_id not in policy['allowed_chats']:
                raise Fault('codex_owner_chat_denied', 403)
            return job['source_id']

    def _file(self, name, args, principal, scopes, bearer):
        if self.extensions is None:
            raise Fault('codex_result_files_unavailable', 403)
        with self.db.connect() as c:
            job = self._job(c, principal, args['chat_id'], args['job_id'])
            if job['state'] not in TERMINAL:
                raise Fault('codex_terminal_job_required', 409)
            if c.execute('SELECT 1 FROM q4_codex_messages WHERE job_id=?', (job['id'],)).fetchone():
                raise Fault('codex_result_already_finalized', 409)
            grant = self._grant(c, sha(bearer or ''))
            c.execute('UPDATE q4_codex_jobs SET token_hash=?,expires_at=? WHERE id=?',
                (sha(bearer), min(grant['expires_at'], self.policy()['expires_at']), job['id']))
        normalized = {k: v for k, v in args.items() if k != 'job_id'} | {'turn_id': args['job_id']}
        return self.extensions.call_result(FILE_TOOL_MAP[name], normalized, principal, scopes, job_context=True)

    @staticmethod
    def message_view(row):
        return {k: row[k] for k in ('reply_id', 'job_id', 'state', 'qq_message_id')} | {
            'delivery_confirmed': row['state'] == 'sent', 'requires_review': row['state'] == 'needs_review'}

    def claim(self, c):
        if not self.enabled:
            return None
        c.execute("UPDATE q4_codex_messages SET state='needs_review' WHERE state='sending' AND claimed_at<?", (self.clock() - 90,))
        rows = c.execute("SELECT m.*,j.chat_id,j.source_id,i.message_id FROM q4_codex_messages m JOIN q4_codex_jobs j ON j.id=m.job_id JOIN incoming i ON i.id=j.source_id WHERE m.state='queued' ORDER BY m.created_at LIMIT 32").fetchall()
        for row in rows:
            try:
                grant = self._grant(c, row['token_hash'])
                self.authorize('oauth:owner', grant['scopes'].split(), row['chat_id'], (READ, 'qq:reply'))
                if row['expires_at'] <= self.clock():
                    raise Fault('codex_result_expired', 403)
            except Fault:
                c.execute("UPDATE q4_codex_messages SET state='expired' WHERE reply_id=?", (row['reply_id'],))
                continue
            if c.execute('SELECT 1 FROM q4_codex_messages WHERE claimed_at>?', (self.clock() - 1,)).fetchone():
                return None
            token = secrets.token_urlsafe(32)
            c.execute("UPDATE q4_codex_messages SET state='sending',claim_hash=?,claimed_at=? WHERE reply_id=?", (sha(token), self.clock(), row['reply_id']))
            return {'reply_id': row['reply_id'], 'chat_id': row['chat_id'], 'message_id': row['message_id'],
                'text': row['text'], 'segments': [{'type': 'text', 'text': row['text']}],
                'quote_message_id': None, 'claim_token': token}
        return None

    def ack(self, c, msg):
        row = c.execute('SELECT * FROM q4_codex_messages WHERE reply_id=?', (msg.reply_id,)).fetchone()
        if row is None:
            return None
        if not row['claim_hash'] or not hmac.compare_digest(row['claim_hash'], sha(msg.claim_token)):
            raise ValueError('codex_result_claim_denied')
        if msg.delivered and (not msg.qq_message_id or re.fullmatch(r'-?[0-9]{1,32}', msg.qq_message_id) is None or int(msg.qq_message_id) == 0):
            raise ValueError('codex_result_native_id_required')
        if not msg.delivered and msg.qq_message_id is not None:
            raise ValueError('codex_result_invalid_ack')
        fingerprint = sha(canonical({'delivered': msg.delivered, 'id': msg.qq_message_id}))
        if row['ack_hash'] and row['ack_hash'] != fingerprint:
            raise ValueError('codex_result_ack_conflict')
        if not row['ack_hash']:
            c.execute('UPDATE q4_codex_messages SET state=?,qq_message_id=?,ack_hash=?,acked_at=? WHERE reply_id=?',
                ('sent' if msg.delivered else 'needs_review', msg.qq_message_id, fingerprint, self.clock(), msg.reply_id))
            if msg.delivered:
                job = c.execute('SELECT chat_id FROM q4_codex_jobs WHERE id=?', (row['job_id'],)).fetchone()
                c.execute('INSERT OR IGNORE INTO q4_native_cache VALUES(?,?,?,?,?,?)',
                    (job['chat_id'], msg.qq_message_id, 'assistant', row['text'],
                     canonical([{'type': 'text', 'text': row['text']}]),
                     datetime.fromtimestamp(row['created_at'], timezone.utc).isoformat().replace('+00:00', 'Z')))
        return {'ok': True, **self.message_view(c.execute('SELECT * FROM q4_codex_messages WHERE reply_id=?', (msg.reply_id,)).fetchone())}

    def close(self):
        with self.guard:
            for _, client in self.clients.values():
                client.close()
            self.clients.clear()
