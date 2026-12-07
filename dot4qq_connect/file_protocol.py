"""Closed, bounded file capability schema; no local absolute paths on the wire."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .common import Fault, MAX_BODY, canonical, fields, identifier, integer, safe_text

MAX_FILE_BYTES = 16 * 1024
MAX_ENTRIES = 100
MAX_INSPECTED = 1000
FILE_KINDS = frozenset({'file.list', 'file.read_text'})
FILE_SHARE = 'connect.files.share'
FILE_SCOPES = frozenset({'connect.files.list', 'connect.files.read', FILE_SHARE, 'connect.files.jobs.read'})
OP_SCOPE = {'file.list': 'connect.files.list', 'file.read_text': 'connect.files.read'}
TEXT_SUFFIXES = frozenset({'.txt', '.md', '.py', '.js', '.ts', '.css', '.html', '.json', '.yaml', '.yml', '.toml', '.csv', '.log'})
ERRORS = frozenset({'file_not_found', 'file_access_denied', 'file_type_denied', 'file_link_denied',
    'file_too_large', 'file_not_utf8', 'file_changed', 'file_root_changed', 'file_root_unavailable', 'file_read_failed'})


def component(value):
    try: size = len(value.encode('utf-8')) if isinstance(value, str) else 0
    except UnicodeError as exc: raise Fault('invalid_file_path') from exc
    if (not isinstance(value, str) or not value or size > 240
            or value.startswith('.') or value.endswith(('.', ' '))
            or any(ord(c) < 32 or ord(c) == 127 or c in '/\\:%<>"|?*' for c in value)
            or value.split('.')[0].upper() in {'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$',
                *(f'COM{x}' for x in range(1, 10)), *(f'LPT{x}' for x in range(1, 10))}):
        raise Fault('invalid_file_path')
    return value


def relative_path(value, *, allow_empty=False):
    try: size = len(value.encode('utf-8')) if isinstance(value, str) else 0
    except UnicodeError as exc: raise Fault('invalid_file_path') from exc
    if not isinstance(value, str) or size > 1024:
        raise Fault('invalid_file_path')
    if value == '' and allow_empty: return value
    parts = value.split('/')
    if len(parts) > 8: raise Fault('invalid_file_path')
    for part in parts: component(part)
    return value


def principal(value):
    if not isinstance(value, str) or not value or len(value) > 128 or any(ord(c) < 33 for c in value):
        raise Fault('invalid_file_grant')
    return value


def operations(value):
    if (not isinstance(value, list) or not value or any(not isinstance(x,str) for x in value) or len(value) != len(set(value))
            or not set(value).issubset(FILE_KINDS)):
        raise Fault('invalid_file_grant')
    return frozenset(value)


def request(value, kind):
    if not isinstance(kind,str) or kind not in FILE_KINDS: raise Fault('file_capability_denied', 403)
    fields(value, {'root_id', 'relative_path', 'grant_id', 'principal_id', 'chat_id', 'expires_at'})
    for name in ('root_id', 'grant_id', 'chat_id'): identifier(value[name])
    principal(value['principal_id'])
    relative_path(value['relative_path'], allow_empty=kind == 'file.list')
    integer(value['expires_at'], 1, 2**53-1)
    return value


def inventory(values):
    if not isinstance(values, list) or len(values) > 16: raise Fault('invalid_file_grant')
    seen = set()
    for value in values:
        fields(value, {'root_id', 'grant_id', 'principal_id', 'chat_id', 'expires_at', 'operations'})
        for name in ('root_id', 'grant_id', 'chat_id'): identifier(value[name])
        principal(value['principal_id']); integer(value['expires_at'], 1, 2**53-1)
        operations(value['operations'])
        if value['root_id'] in seen: raise Fault('duplicate_file_root')
        seen.add(value['root_id'])
    return values


@dataclass(frozen=True)
class FileGrant:
    node_id: str
    root_id: str
    grant_id: str
    chat_id: str
    expires_at: int
    operations: frozenset[str]
    share_with_dot: bool


def validate_result(result, kind, params):
    base = {'schema_version', 'kind', 'root_id', 'relative_path', 'collected_at', 'error'}
    if not isinstance(result, dict): raise Fault('invalid_file_result')
    if result.get('error') is not None:
        fields(result, base)
        if not isinstance(result['error'],str) or result['error'] not in ERRORS: raise Fault('invalid_file_result')
    elif kind == 'file.list':
        fields(result, base | {'entries', 'truncated'})
        if type(result['truncated']) is not bool or not isinstance(result['entries'], list) or len(result['entries']) > MAX_ENTRIES:
            raise Fault('invalid_file_result')
        seen = set()
        for entry in result['entries']:
            fields(entry, {'name', 'type', 'size_bytes'})
            name = component(entry['name'])
            if name in seen or entry['type'] not in ('directory', 'text_file'): raise Fault('invalid_file_result')
            seen.add(name)
            if entry['type'] == 'directory':
                if entry['size_bytes'] is not None: raise Fault('invalid_file_result')
            else:
                if '.'+name.rsplit('.', 1)[-1].lower() not in TEXT_SUFFIXES: raise Fault('invalid_file_result')
                integer(entry['size_bytes'], 0, 2**63-1)
    else:
        fields(result, base | {'text', 'sha256', 'size_bytes'})
        text = result['text']
        if not isinstance(text, str) or any((ord(c) < 32 and c not in '\n\r\t') or ord(c) == 127 for c in text):
            raise Fault('invalid_file_result')
        try: raw = text.encode('utf-8')
        except UnicodeError as exc: raise Fault('invalid_file_result') from exc
        integer(result['size_bytes'], 0, MAX_FILE_BYTES)
        if len(raw) != result['size_bytes'] or hashlib.sha256(raw).hexdigest() != result['sha256']:
            raise Fault('invalid_file_result')
    if (type(result['schema_version']) is not int or result['schema_version'] != 1 or result['kind'] != kind
            or any(result[key] != params[key] for key in ('root_id', 'relative_path'))):
        raise Fault('invalid_file_result')
    safe_text(result['collected_at'], 40)
    if len(canonical(result).encode('utf-8')) > MAX_BODY-4096: raise Fault('file_result_too_large', 413)
    return result
