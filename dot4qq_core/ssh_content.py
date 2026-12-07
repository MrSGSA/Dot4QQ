"""One-request file/Codex history reader behind a fixed SSH public-key command.

No model requests, persistent daemon, thread resume, file writes or arbitrary
commands. Policy paths and executable paths are installed by the operator.
"""
from __future__ import annotations

import json
import os
import re
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

from dot4qq_connect.common import Fault, decode, fields
from .codex_rpc import CodexRPC
from .ssh_file_read import directory_page, text_page, bounded_integer, relative_path, MAX_FILE

FILE_SCOPE = 'devices.files.read'
CODEX_SCOPE = 'devices.codex.read'
FILE_OPERATIONS = frozenset({'files.roots.list', 'files.directory.list', 'files.text.read'})
CODEX_OPERATIONS = frozenset({'codex.history.list', 'codex.history.read'})
CONTENT_OPERATIONS = FILE_OPERATIONS | CODEX_OPERATIONS
ID = re.compile(r'[a-z0-9][a-z0-9-]{0,63}\Z')
THREAD_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z')


def names(values):
    if (not isinstance(values, list) or len(values) > 16
            or any(not isinstance(v, str) or not ID.fullmatch(v) for v in values)
            or len(set(values)) != len(values)):
        raise Fault('ssh_content_invalid_root_ids')
    return values


def validate_result(operation, value, args):
    """Only the declared result fields may cross back into the MCP service."""
    def need(condition):
        if not condition:
            raise Fault('ssh_invalid_content_response', 502)
    def revision(v):
        need(isinstance(v, str) and re.fullmatch(r'[a-f0-9]{64}', v) is not None)
    def summary(item):
        fields(item, {'thread_id', 'title', 'workspace_id', 'cwd', 'created_at', 'updated_at',
                      'live_status_available', 'activity_state', 'continue_allowed'})
        need(isinstance(item['thread_id'], str) and THREAD_ID.fullmatch(item['thread_id']) is not None)
        need(isinstance(item['title'], str) and len(item['title']) <= 160)
        need(item['workspace_id'] in args['workspace_ids'])
        need(isinstance(item['cwd'], str) and len(item['cwd']) <= 1024)
        need(item['live_status_available'] is False and item['continue_allowed'] is False
             and item['activity_state'] == 'not_observed')
        need(all(item[k] is None or type(item[k]) is int for k in ('created_at', 'updated_at')))
    if operation == 'files.roots.list':
        fields(value, {'roots', 'connection_checked'})
        need(value['connection_checked'] is True and isinstance(value['roots'], list))
        need(len(value['roots']) == len(args['root_ids']))
        for item, name in zip(value['roots'], args['root_ids']):
            fields(item, {'id', 'display_name'})
            need(item['id'] == name and isinstance(item['display_name'], str) and len(item['display_name']) <= 80)
    elif operation == 'files.directory.list':
        fields(value, {'root_id', 'path', 'entries', 'revision', 'next_offset', 'content_is_untrusted'})
        need(value['root_id'] == args['root_id'] and value['path'] == args.get('path', '')
             and value['content_is_untrusted'] is True)
        need(isinstance(value['entries'], list) and len(value['entries']) <= args.get('limit', 30))
        revision(value['revision'])
        for item in value['entries']:
            fields(item, {'name', 'kind', 'bytes', 'modified_at'})
            need(len(relative_path(item['name'])) == 1 and item['kind'] in ('text_file', 'directory'))
            need(item['bytes'] is None if item['kind'] == 'directory' else
                 type(item['bytes']) is int and 0 <= item['bytes'] <= 2**63 - 1)
            need(isinstance(item['modified_at'], str) and len(item['modified_at']) <= 50)
        need(value['next_offset'] is None or value['next_offset'] == args.get('offset', 0) + args.get('limit', 30))
    elif operation == 'files.text.read':
        fields(value, {'root_id', 'path', 'text', 'offset', 'next_offset', 'sha256', 'bytes', 'encoding', 'content_is_untrusted'})
        need(value['root_id'] == args['root_id'] and value['path'] == args['path']
             and value['content_is_untrusted'] is True and value['encoding'] == 'utf-8')
        need(isinstance(value['text'], str) and len(value['text']) <= args.get('max_chars', 4000)
             and '\x00' not in value['text'])
        need(type(value['bytes']) is int and 0 <= value['bytes'] <= MAX_FILE)
        need(type(value['offset']) is int and value['offset'] == args.get('offset', 0))
        need(value['next_offset'] is None or value['next_offset'] == value['offset'] + len(value['text']))
        revision(value['sha256'])
        need('expected_sha256' not in args or args['expected_sha256'] == value['sha256'])
    elif operation == 'codex.history.list':
        fields(value, {'threads', 'next_cursor', 'live_status_available', 'history_is_not_live_process_status', 'model_turns_started'})
        need(isinstance(value['threads'], list) and len(value['threads']) <= args.get('limit', 10))
        for item in value['threads']:
            summary(item)
        need(value['live_status_available'] is False)
        need(value['next_cursor'] is None or isinstance(value['next_cursor'], str) and len(value['next_cursor']) <= 2048)
    else:
        fields(value, {'thread', 'recent_turns', 'history_is_not_live_process_status', 'model_turns_started'})
        summary(value['thread'])
        need(value['thread']['thread_id'] == args['thread_id'])
        need(isinstance(value['recent_turns'], list) and len(value['recent_turns']) <= 3)
        for turn in value['recent_turns']:
            fields(turn, {'native_turn_id', 'recorded_status', 'assistant_result', 'content_is_untrusted'})
            need(isinstance(turn['native_turn_id'], str) and len(turn['native_turn_id']) <= 128)
            need(turn['recorded_status'] in ('inProgress', 'completed', 'failed', 'interrupted', 'unknown'))
            need(isinstance(turn['assistant_result'], str) and len(turn['assistant_result']) <= 4000
                 and turn['content_is_untrusted'] is True)
        need(sum(len(t['assistant_result']) for t in value['recent_turns']) <= 8000)
    if operation in CODEX_OPERATIONS:
        need(value['history_is_not_live_process_status'] is True
             and type(value['model_turns_started']) is int and value['model_turns_started'] == 0)
    return value


def load_policy(path, clock=time.time):
    try:
        path = Path(path)
        if path.is_symlink() or path.stat().st_size > 65536:
            raise ValueError()
        data = decode(path.read_bytes())
        fields(data, {'version', 'device_id', 'hostname', 'expires_at', 'file_roots'}, {'codex'})
        if (type(data['version']) is not int or data['version'] != 1
                or not isinstance(data['device_id'], str) or not ID.fullmatch(data['device_id'])
                or data['hostname'].casefold() != socket.gethostname().casefold()
                or (data['expires_at'] is not None and
                    (type(data['expires_at']) is not int or data['expires_at'] < 1 or data['expires_at'] <= clock()))
                or not isinstance(data['file_roots'], dict) or len(data['file_roots']) > 16):
            raise ValueError()
        names(list(data['file_roots']))
        for root in data['file_roots'].values():
            fields(root, {'path', 'display_name'})
            if not Path(root['path']).is_absolute() or not isinstance(root['display_name'], str):
                raise ValueError()
        if 'codex' in data:
            codex = data['codex']
            fields(codex, {'executable', 'home', 'workspaces'})
            if (not Path(codex['executable']).is_absolute() or not Path(codex['home']).is_absolute()
                    or not isinstance(codex['workspaces'], dict) or not codex['workspaces']):
                raise ValueError()
            names(list(codex['workspaces']))
            for root in codex['workspaces'].values():
                fields(root, {'path', 'display_name'})
                if not Path(root['path']).is_absolute() or not Path(root['path']).is_dir():
                    raise ValueError()
        return data
    except (OSError, ValueError, KeyError, TypeError, AttributeError, Fault) as exc:
        raise Fault('ssh_content_policy_unavailable', 403) from exc


class CodexHistory:
    def __init__(self, config, allowed, rpc_factory=CodexRPC):
        self.config, self.allowed, self.rpc_factory = config, allowed, rpc_factory

    def workspace(self, cwd):
        if not isinstance(cwd, str) or not Path(cwd).is_absolute():
            return None
        actual = Path(cwd).resolve()
        return next((name for name in self.allowed
                     if actual.is_relative_to(Path(self.config['workspaces'][name]['path']).resolve())), None)

    def summary(self, thread):
        workspace = self.workspace(thread.get('cwd'))
        if workspace is None:
            raise Fault('ssh_codex_workspace_denied', 403)
        thread_id = thread.get('id')
        if not isinstance(thread_id, str) or not THREAD_ID.fullmatch(thread_id):
            raise Fault('ssh_codex_invalid_response', 502)
        return {'thread_id': thread_id, 'title': str(thread.get('name') or thread.get('preview') or '')[:160],
                'workspace_id': workspace, 'cwd': thread['cwd'],
                'created_at': thread.get('createdAt'), 'updated_at': thread.get('updatedAt'),
                'live_status_available': False, 'activity_state': 'not_observed', 'continue_allowed': False}

    def query(self, operation, args):
        executable = Path(self.config['executable'])
        if not executable.is_file():
            raise Fault('ssh_codex_executable_unavailable', 503)
        env = dict(os.environ)
        env['CODEX_HOME'] = self.config['home']
        cwd = self.config['workspaces'][self.allowed[0]]['path']
        deadline = time.monotonic() + 12
        with self.rpc_factory([str(executable), 'app-server', '--listen', 'stdio://'], env=env, cwd=cwd,
                              timeout=6, collect_notifications=False) as client:
            def read(method, params):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Fault('ssh_codex_read_timeout', 504)
                return client.call(method, params, timeout=remaining)
            if operation == 'codex.history.list':
                limit = bounded_integer(args.get('limit', 10), 1, 20)
                cursor = args.get('cursor')
                if cursor is not None and (not isinstance(cursor, str) or len(cursor) > 2048):
                    raise Fault('ssh_codex_invalid_cursor')
                found = []
                for _ in range(5):
                    page = read('thread/list', {'limit': limit, 'cursor': cursor, 'useStateDbOnly': True,
                        'modelProviders': [], 'sourceKinds': ['cli', 'appServer'], 'sortKey': 'updated_at'})
                    if not isinstance(page.get('data'), list) or len(page['data']) > limit:
                        raise Fault('ssh_codex_invalid_response', 502)
                    found.extend(self.summary(t) for t in page['data'] if self.workspace(t.get('cwd')) is not None)
                    cursor = page.get('nextCursor')
                    if found or not cursor:
                        break
                return {'threads': found, 'next_cursor': cursor, 'live_status_available': False,
                        'history_is_not_live_process_status': True, 'model_turns_started': 0}
            thread_id = args.get('thread_id')
            if not isinstance(thread_id, str) or not THREAD_ID.fullmatch(thread_id):
                raise Fault('ssh_codex_invalid_thread_id')
            thread = read('thread/read', {'threadId': thread_id})['thread']
            summary = self.summary(thread)
            page = read('thread/turns/list', {'threadId': thread_id, 'limit': 3,
                                                  'sortDirection': 'desc', 'itemsView': 'full'})
            turns, remaining = [], 8000
            for turn in page['data'][:3]:
                final = '\n'.join(item.get('text', '') for item in turn.get('items', [])
                                  if item.get('type') == 'agentMessage'
                                  and item.get('phase') in (None, 'final_answer') and isinstance(item.get('text'), str))
                excerpt = final[-min(4000, remaining):] if remaining else ''
                remaining -= len(excerpt)
                recorded = turn.get('status')
                turns.append({'native_turn_id': str(turn.get('id') or '')[:128],
                              'recorded_status': recorded if recorded in ('inProgress', 'completed', 'failed', 'interrupted') else 'unknown',
                              'assistant_result': excerpt, 'content_is_untrusted': True})
            return {'thread': summary, 'recent_turns': turns, 'history_is_not_live_process_status': True,
                    'model_turns_started': 0}


def handle(policy, request, rpc_factory=CodexRPC):
    fields(request, {'operation', 'args'})
    op, args = request['operation'], request['args']
    if not isinstance(op, str) or op not in CONTENT_OPERATIONS:
        raise Fault('ssh_content_operation_denied', 403)
    if not isinstance(args, dict):
        raise Fault('ssh_content_invalid_arguments')
    if op in FILE_OPERATIONS:
        if op == 'files.roots.list':
            fields(args, {'root_ids'})
            allowed = names(args['root_ids'])
            if not set(allowed) <= policy['file_roots'].keys():
                raise Fault('ssh_file_root_denied', 403)
            result = {'roots': [{'id': name, 'display_name': policy['file_roots'][name]['display_name']} for name in allowed],
                      'connection_checked': True}
        else:
            optional = {'path', 'offset', 'limit', 'expected_revision'} if op == 'files.directory.list' else {
                'offset', 'max_chars', 'expected_sha256'}
            required = {'root_id'} if op == 'files.directory.list' else {'root_id', 'path'}
            fields(args, required, optional)
            name = args['root_id']
            if not isinstance(name, str) or name not in policy['file_roots']:
                raise Fault('ssh_file_root_denied', 403)
            reader = directory_page if op == 'files.directory.list' else text_page
            result = reader(policy['file_roots'][name]['path'], args) | {'root_id': name}
    else:
        required = {'workspace_ids'} if op == 'codex.history.list' else {'workspace_ids', 'thread_id'}
        fields(args, required, {'limit', 'cursor'} if op == 'codex.history.list' else set())
        allowed = names(args['workspace_ids'])
        if not allowed or 'codex' not in policy or not set(allowed) <= policy['codex']['workspaces'].keys():
            raise Fault('ssh_codex_workspace_denied', 403)
        result = CodexHistory(policy['codex'], allowed, rpc_factory).query(op, args)
    return {'schema_version': 1, 'operation': op, 'device_id': policy['device_id'],
            'hostname': socket.gethostname(), 'sampled_at': datetime.now(timezone.utc).isoformat(),
            'read_only': True, 'result': result}


def serve(policy_path, stdin, stdout):
    try:
        policy = load_policy(policy_path)
        raw = stdin.read(16385)
        if len(raw) > 16384:
            raise Fault('ssh_content_request_too_large', 413)
        result = handle(policy, decode(raw))
        if load_policy(policy_path) != policy:
            raise Fault('ssh_content_policy_changed', 403)
    except Fault as exc:
        result = {'error': exc.code, 'status': exc.status}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        result = {'error': 'ssh_content_read_failed', 'status': 502}
    encoded = json.dumps(result, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    if len(encoded) > 65536:
        encoded = b'{"error":"ssh_content_response_too_large","status":502}'
    stdout.write(encoded + b'\n'); stdout.flush()
