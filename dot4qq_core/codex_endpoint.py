"""Fixed SSH command for Codex. No arbitrary RPC, shell, paths or credentials.

snapshot mode only reads persisted threads. shared mode uses the CLI's own
daemon and may continue an explicitly allowed thread that it reports idle.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
import threading
import time
from contextlib import closing
from pathlib import Path

from dot4qq_connect.common import Fault
from .codex_rpc import CodexRPC

THREAD = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
REQUEST = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{7,127}$')
TERMINAL = frozenset({'completed', 'interrupted', 'failed'})


def text(value, maximum=8000):
    return value[:maximum] if isinstance(value, str) else ''


def check_fields(data, required, optional=()):
    if not isinstance(data, dict) or not set(required) <= data.keys() or data.keys() - set(required) - set(optional):
        raise Fault('codex_invalid_arguments', 400)


def uuid_value(value):
    if not isinstance(value, str) or THREAD.fullmatch(value) is None:
        raise Fault('codex_invalid_thread_id', 400)
    return value


class CodexEndpoint:
    def __init__(self, path, *, rpc_factory=CodexRPC, clock=time.time):
        self.path, self.rpc_factory, self.clock = Path(path), rpc_factory, clock
        self.rpc = None
        self.guard = threading.RLock()
        self.policy = self.load()

    def load(self):
        try:
            if self.path.is_symlink() or self.path.stat().st_size > 16384:
                raise ValueError()
            d = json.loads(self.path.read_text(encoding='utf-8'))
            check_fields(d, {'version', 'codex_executable', 'codex_home', 'roots', 'mode',
                'continue_threads', 'journal_path', 'expires_at'})
            if (d['version'] != 1 or d['mode'] not in ('snapshot', 'shared')
                    or type(d['expires_at']) is not int or d['expires_at'] <= self.clock()
                    or not isinstance(d['roots'], list) or not 1 <= len(d['roots']) <= 16
                    or not isinstance(d['continue_threads'], list) or len(d['continue_threads']) > 100):
                raise ValueError()
            for field in ('codex_executable', 'codex_home', 'journal_path'):
                if not isinstance(d[field], str) or not Path(d[field]).is_absolute():
                    raise ValueError()
            for root in d['roots']:
                if not isinstance(root, str) or not Path(root).is_absolute() or not Path(root).is_dir():
                    raise ValueError()
            for thread in d['continue_threads']:
                uuid_value(thread)
            if d['mode'] == 'snapshot' and d['continue_threads']:
                raise ValueError()
            return d
        except (OSError, ValueError, TypeError, KeyError) as exc:
            raise Fault('codex_endpoint_policy_unavailable', 403) from exc

    def _allowed(self, cwd):
        if not isinstance(cwd, str) or not Path(cwd).is_absolute():
            return False
        p = Path(cwd).resolve()
        return any(p.is_relative_to(Path(root).resolve()) for root in self.policy['roots'])

    def _client(self):
        if self.rpc is None:
            env = dict(os.environ)
            # Use the existing account locally. Never return or copy its auth file.
            env['CODEX_HOME'] = self.policy['codex_home']
            args = ([sys.executable, '-X', 'utf8', str(Path(__file__).with_name('codex_shared_proxy.py')),
                '--policy', str(self.path.resolve())] if self.policy['mode'] == 'shared' else
                [self.policy['codex_executable'], 'app-server', '--stdio'])
            self.rpc = self.rpc_factory(args, env=env, cwd=self.policy['roots'][0], collect_notifications=False)
        return self.rpc

    def _thread(self, thread_id):
        t = self._client().call('thread/read', {'threadId': uuid_value(thread_id)})['thread']
        if not self._allowed(t.get('cwd')):
            raise Fault('codex_workspace_denied', 403)
        return t

    def _summary(self, t):
        shared = self.policy['mode'] == 'shared'
        loaded = shared and t.get('status', {}).get('type') in ('idle', 'active', 'systemError')
        return {'thread_id': t['id'], 'title': text(t.get('name') or t.get('preview'), 160),
            'cwd': t['cwd'], 'created_at': t.get('createdAt'), 'updated_at': t.get('updatedAt'),
            'runtime_status': t.get('status', {}).get('type', 'unknown'),
            'active_flags': t.get('status', {}).get('activeFlags', [])[:8],
            'runtime_scope': 'shared_daemon' if shared else 'snapshot_process_only',
            'runtime_sampled_at': int(self.clock()), 'loaded_on_shared_runtime': loaded,
            'external_terminal_activity_verified': loaded,
            'standalone_terminal_activity_observed': False,
            'continue_allowed': shared and t['id'] in self.policy['continue_threads']
                and t.get('status', {}).get('type') == 'idle'}

    @staticmethod
    def _turn(t):
        messages = [text(i.get('text'), 4000) for i in t.get('items', [])
                    if i.get('type') == 'agentMessage' and i.get('text')]
        return {'native_turn_id': t['id'], 'status': t.get('status', 'unknown'),
                'assistant_text': '\n'.join(messages)[-8000:],
                'text_is_untrusted_task_data': True}

    def call(self, method, args):
        with self.guard:
            current = self.load()
            if current != self.policy:
                self.close()
                self.policy = current
            if method == 'threads/list':
                check_fields(args, set(), {'cursor', 'loaded_cursor', 'limit'})
                limit = args.get('limit', 10)
                if type(limit) is not int or not 1 <= limit <= 20:
                    raise Fault('codex_invalid_limit', 400)
                cursor, loaded_cursor = args.get('cursor'), args.get('loaded_cursor')
                for value in (cursor, loaded_cursor):
                    if value is not None and (not isinstance(value, str) or len(value) > 2048):
                        raise Fault('codex_invalid_cursor', 400)
                shared = self.policy['mode'] == 'shared'
                if loaded_cursor is not None and not shared:
                    raise Fault('codex_live_cursor_requires_shared', 400)
                loaded, loaded_next = [], None
                if shared:
                    # New/unsaved TUI threads may not exist in the state DB.
                    # Keep their cursor separate so history pagination never
                    # skips rows to make room for live summaries.
                    page = self._client().call('thread/loaded/list', {'limit': limit, 'cursor': loaded_cursor})
                    loaded_next = page.get('nextCursor')
                    for thread_id in page['data'][:limit]:
                        t = self._client().call('thread/read', {'threadId': uuid_value(thread_id)})['thread']
                        if self._allowed(t.get('cwd')):
                            loaded.append(self._summary(t))
                found = []
                # Do not use scan-and-repair while inspecting the user's account.
                for _ in range(5):
                    result = self._client().call('thread/list', {'limit': limit,
                        'cursor': cursor, 'modelProviders': [], 'useStateDbOnly': True,
                        'sortKey': 'updated_at', 'sourceKinds': ['cli', 'appServer']})
                    found.extend(self._summary(t) for t in result['data'] if self._allowed(t.get('cwd')))
                    cursor = result.get('nextCursor')
                    if found or not cursor:
                        break
                return {'threads': found, 'next_cursor': cursor, 'loaded_threads': loaded,
                    'loaded_next_cursor': loaded_next, 'live_status_available': shared,
                    'runtime_sampled_at': int(self.clock()), 'standalone_terminal_activity_observed': False,
                    'read_only': True}
            if method == 'threads/read':
                check_fields(args, {'thread_id'})
                thread = self._thread(args['thread_id'])
                summary = self._summary(thread)
                try:
                    result = self._client().call('thread/turns/list', {'threadId': thread['id'],
                        'limit': 3, 'sortDirection': 'desc', 'itemsView': 'full'})
                except Fault as exc:
                    if not summary['loaded_on_shared_runtime'] or exc.code != 'codex_rpc_rejected':
                        raise
                    # A fresh TUI has a live status before any rollout exists.
                    # Preserve that read; explicitly mark history unavailable,
                    # rather than interpreting a rejected history read as empty.
                    return {'thread': summary, 'turns': [], 'turn_history_available': False,
                        'turn_history_error': exc.code, 'read_only': True, 'history_is_not_live_process_status': True}
                return {'thread': self._summary(thread), 'turns': [self._turn(t) for t in result['data']],
                    'turn_history_available': True, 'read_only': True, 'history_is_not_live_process_status': True}
            if method == 'turns/read':
                check_fields(args, {'thread_id', 'native_turn_id'})
                thread = self._thread(args['thread_id'])
                uuid_value(args['native_turn_id'])
                cursor = None
                for _ in range(10):
                    page = self._client().call('thread/turns/list', {'threadId': thread['id'],
                        'limit': 20, 'cursor': cursor, 'sortDirection': 'desc', 'itemsView': 'full'})
                    for turn in page['data']:
                        if turn['id'] == args['native_turn_id']:
                            return {'thread_id': thread['id'], 'turn': self._turn(turn), 'read_only': True}
                    cursor = page.get('nextCursor')
                    if not cursor:
                        break
                raise Fault('codex_native_turn_not_found', 404)
            if method == 'threads/continue':
                return self._continue(args)
            raise Fault('codex_method_denied', 403)

    def _continue(self, args):
        check_fields(args, {'thread_id', 'request_id', 'instruction'})
        uuid_value(args['thread_id'])
        if (not isinstance(args['request_id'], str) or REQUEST.fullmatch(args['request_id']) is None
                or not isinstance(args['instruction'], str) or not 1 <= len(args['instruction'].strip()) <= 8000):
            raise Fault('codex_invalid_arguments', 400)
        if self.policy['mode'] != 'shared' or args['thread_id'] not in self.policy['continue_threads']:
            raise Fault('codex_continue_not_enabled_for_thread', 403)
        fingerprint = hashlib.sha256(json.dumps(args, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        path = Path(self.policy['journal_path'])
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path, timeout=10)) as c, c:
            c.execute('CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, result TEXT)')
            c.execute('CREATE TABLE IF NOT EXISTS thread_claims (thread_id TEXT PRIMARY KEY, request_id TEXT NOT NULL)')
            c.execute('BEGIN IMMEDIATE')
            old = c.execute('SELECT fingerprint,result FROM requests WHERE id=?', (args['request_id'],)).fetchone()
            if old:
                if old[0] != fingerprint:
                    raise Fault('codex_request_conflict', 409)
                return json.loads(old[1]) if old[1] else {'state': 'needs_review', 'retry_execution': False}
            if c.execute('SELECT 1 FROM thread_claims WHERE thread_id=?', (args['thread_id'],)).fetchone():
                raise Fault('codex_thread_execution_pending_review', 409)
            thread = self._thread(args['thread_id'])
            if thread.get('status', {}).get('type') != 'idle':
                raise Fault('codex_thread_not_verified_idle', 409)
            c.execute('INSERT INTO requests VALUES(?,?,NULL)', (args['request_id'], fingerprint))
            c.execute('INSERT INTO thread_claims VALUES(?,?)', (args['thread_id'], args['request_id']))
            c.commit()  # A crash after this point must never retry turn/start.
            result = {'state': 'needs_review', 'retry_execution': False}
            try:
                resumed = self._client().call('thread/resume', {'threadId': thread['id'], 'excludeTurns': True})['thread']
                if not self._allowed(resumed.get('cwd')) or resumed.get('status', {}).get('type') != 'idle':
                    raise Fault('codex_thread_not_verified_idle', 409)
                turn = self._client().call('turn/start', {'threadId': thread['id'],
                    'input': [{'type': 'text', 'text': args['instruction']}],
                    'clientUserMessageId': args['request_id']})['turn']
                result = {'state': 'accepted', 'thread_id': thread['id'], 'native_turn_id': turn['id'],
                          'native_status': turn['status'], 'retry_execution': False}
            except Fault:
                pass
            c.execute('UPDATE requests SET result=? WHERE id=?', (json.dumps(result), args['request_id']))
            if result['state'] == 'accepted':
                c.execute('DELETE FROM thread_claims WHERE thread_id=? AND request_id=?',
                          (args['thread_id'], args['request_id']))
            return result

    def close(self):
        if self.rpc is not None:
            self.rpc.close()
            self.rpc = None


def serve(policy_path, stdin, stdout):
    endpoint = CodexEndpoint(policy_path)
    try:
        for raw in iter(lambda: stdin.readline(64 * 1024 + 1), b''):
            if len(raw) > 64 * 1024 or not raw.endswith(b'\n'):
                break
            request_id = None
            try:
                obj = json.loads(raw)
                check_fields(obj, {'id', 'method', 'params'})
                request_id = obj['id']
                result = endpoint.call(obj['method'], obj['params'])
                response = {'id': request_id, 'result': result}
            except Fault as exc:
                response = {'id': request_id, 'error': {'code': exc.code, 'status': exc.status}}
            except (ValueError, KeyError, TypeError, OSError, sqlite3.Error):
                response = {'id': request_id, 'error': {'code': 'codex_endpoint_failure', 'status': 503}}
            stdout.write(json.dumps(response, ensure_ascii=False, separators=(',', ':')).encode() + b'\n')
            stdout.flush()
    finally:
        endpoint.close()
