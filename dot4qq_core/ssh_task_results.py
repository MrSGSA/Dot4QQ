"""Closed task-output protocol; bytes never become an MCP text response."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import datetime

from dot4qq_connect.common import Fault, fields, _object

SCOPE = 'devices.tasks.results.read'
OPERATIONS = frozenset({'tasks.files.list', 'tasks.files.read'})
MAX_FILE = 4 * 1024 * 1024
MAX_ENVELOPE = 6 * 1024 * 1024
SUFFIXES = frozenset({'png', 'docx', 'pptx', 'md', 'txt'})
SHA = re.compile(r'[a-f0-9]{64}\Z')


def relative_path(value, *, directory=False):
    if not isinstance(value, str) or len(value) > 512:
        raise Fault('ssh_task_file_path_denied', 403)
    if directory and value == '':
        return value
    parts = value.split('/')
    for part in parts:
        stem = part.split('.')[0].casefold()
        if (not part or len(part) > 100 or part.startswith('.') or part.endswith((' ', '.'))
                or any(ord(c) < 32 or c in '\\:*?"<>|' for c in part)
                or stem in {'con', 'prn', 'aux', 'nul', 'clock$'}
                or re.fullmatch(r'(?:com|lpt)[1-9]', stem)
                or re.search(r'(?i)(?:credential|password|secret|token|private.?key|^auth(?:\.|$))', part)):
            raise Fault('ssh_task_file_path_denied', 403)
    return value


def decode_envelope(raw, device, operation, args):
    if len(raw) > (MAX_ENVELOPE if operation == 'tasks.files.read' else 65536):
        raise Fault('ssh_task_file_response_too_large', 502)
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_object,
            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if set(data) == {'error', 'status'}:
            if (isinstance(data['error'], str) and re.fullmatch(r'ssh_task_[a-z_]{1,80}', data['error'])
                    and type(data['status']) is int and 400 <= data['status'] <= 599):
                raise Fault(data['error'], data['status'])
            raise ValueError()
        fields(data, {'schema_version', 'operation', 'device_id', 'hostname', 'sampled_at', 'result'})
        if (type(data['schema_version']) is not int or data['schema_version'] != 1
                or data['operation'] != operation or data['device_id'] != device['id']
                or data['hostname'].casefold() != device['hostname'].casefold()
                or datetime.fromisoformat(data['sampled_at']).tzinfo is None):
            raise ValueError()
        value = data['result']
        shared = {'job_id', 'workspace_id', 'fingerprint', 'path', 'content_is_untrusted'}
        if (value['job_id'] != args['job_id'] or value['path'] != args.get('path', '')
                or not isinstance(value['workspace_id'], str) or len(value['workspace_id']) > 64
                or not isinstance(value['fingerprint'], str) or not SHA.fullmatch(value['fingerprint'])
                or value['content_is_untrusted'] is not True):
            raise ValueError()
        if operation == 'tasks.files.list':
            fields(value, shared | {'entries', 'revision', 'next_offset', 'filtered_count'})
            if (not SHA.fullmatch(value['revision']) or not isinstance(value['entries'], list)
                    or len(value['entries']) > args.get('limit', 20)
                    or type(value['filtered_count']) is not int or not 0 <= value['filtered_count'] <= 256):
                raise ValueError()
            offset, limit = args.get('offset', 0), args.get('limit', 20)
            if value['next_offset'] is not None and (type(value['next_offset']) is not int or value['next_offset'] != offset + limit):
                raise ValueError()
            if offset and value['revision'] != args.get('expected_revision'):
                raise Fault('ssh_task_directory_changed', 409)
            seen = set()
            for entry in value['entries']:
                fields(entry, {'name', 'kind', 'bytes', 'sha256'})
                relative_path(entry['name'])
                if '/' in entry['name'] or entry['name'].casefold() in seen:
                    raise ValueError()
                seen.add(entry['name'].casefold())
                if entry['kind'] == 'directory':
                    if entry['bytes'] is not None or entry['sha256'] is not None:
                        raise ValueError()
                elif entry['kind'] == 'file':
                    if (entry['name'].rsplit('.', 1)[-1].casefold() not in SUFFIXES
                            or type(entry['bytes']) is not int or not 1 <= entry['bytes'] <= MAX_FILE
                            or not SHA.fullmatch(entry['sha256'])):
                        raise ValueError()
                else:
                    raise ValueError()
        else:
            fields(value, shared | {'bytes', 'sha256', 'data_base64'})
            if (type(value['bytes']) is not int or not 1 <= value['bytes'] <= MAX_FILE
                    or value['sha256'] != args['expected_sha256'] or not SHA.fullmatch(value['sha256'])
                    or not isinstance(value['data_base64'], str)
                    or len(value['data_base64']) != 4 * ((value['bytes'] + 2) // 3)):
                raise ValueError()
            blob = base64.b64decode(value['data_base64'], validate=True)
            if (len(blob) != value['bytes'] or hashlib.sha256(blob).hexdigest() != value['sha256']
                    or base64.b64encode(blob).decode() != value['data_base64']):
                raise ValueError()
        return data
    except Fault:
        raise
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError):
        raise Fault('ssh_task_file_invalid_response', 502) from None
