"""Separate SSH inventory, per-chat grants and bounded read-only transport."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path, PurePosixPath, PureWindowsPath

from dot4qq_connect.common import Fault, canonical, decode, fields
from .ssh_probe import OPERATIONS, remote_command
from .ssh_content import CONTENT_OPERATIONS, names as root_ids, validate_result as validate_content_result
from .ssh_task_protocol import OPERATIONS as TASK_OPERATIONS, validate_envelope as validate_task_envelope
from .ssh_task_results import OPERATIONS as TASK_FILE_OPERATIONS, MAX_ENVELOPE, decode_envelope as validate_task_files

SCOPE = 'devices.ssh.read'
DEVICE_ID = re.compile(r'[a-z0-9][a-z0-9-]{0,63}\Z')


def text(value, maximum=120):
    if (not isinstance(value, str) or not 1 <= len(value) <= maximum
            or value.strip() != value or not value.isprintable()):
        raise ValueError('invalid_text')
    return value


def read_document(path):
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > 65536:
        raise ValueError('invalid_document')
    return decode(path.read_bytes())


def local_path(value):
    if not Path(text(value, 1024)).is_absolute():
        raise ValueError('absolute_path_required')
    return value


def remote_path(value, platform):
    text(value, 512)
    path = PureWindowsPath(value) if platform == 'windows' else PurePosixPath(value)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('invalid_remote_path')
    return value


class Inventory:
    def __init__(self, path):
        self.path = Path(path)

    def load(self):
        try:
            data = read_document(self.path)
            fields(data, {'version', 'ssh_executable', 'known_hosts_file', 'devices'})
            if type(data['version']) is not int or data['version'] != 1:
                raise ValueError()
            local_path(data['ssh_executable']); local_path(data['known_hosts_file'])
            if not isinstance(data['devices'], list) or not 1 <= len(data['devices']) <= 32:
                raise ValueError()
            seen = set()
            for device in data['devices']:
                fields(device, {'id', 'display_name', 'aliases', 'hostname', 'platform',
                                'login_shell', 'interpreter', 'disk_paths', 'endpoint'}, {'content', 'tasks', 'enrollment_state'})
                if (not isinstance(device['id'], str) or not DEVICE_ID.fullmatch(device['id'])
                        or device['id'] in seen or device['platform'] not in ('linux', 'windows')
                        or device['login_shell'] not in (('posix',) if device['platform'] == 'linux'
                                                       else ('cmd', 'powershell'))):
                    raise ValueError()
                seen.add(device['id'])
                text(device['display_name'], 80)
                if device.get('enrollment_state', 'ready') not in ('ready', 'pending'):
                    raise ValueError()
                if device.get('enrollment_state', 'ready') == 'ready':
                    text(device['hostname'], 253)
                elif device['hostname'] is not None:
                    raise ValueError()
                if not isinstance(device['aliases'], list) or len(device['aliases']) > 16:
                    raise ValueError()
                for alias in device['aliases']:
                    text(alias, 80)
                remote_path(device['interpreter'], device['platform'])
                # The cmd launch prefix has no model input. Restrict its path
                # to characters with the same meaning in cmd and PowerShell.
                if device['platform'] == 'windows' and re.search(r'["%&|<>^!`\r\n]', device['interpreter']):
                    raise ValueError()
                if (not isinstance(device['disk_paths'], list) or not 1 <= len(device['disk_paths']) <= 16
                        or len(set(device['disk_paths'])) != len(device['disk_paths'])):
                    raise ValueError()
                for path in device['disk_paths']:
                    remote_path(path, device['platform'])
                endpoint = device['endpoint']
                fields(endpoint, {'host', 'port', 'username', 'identity_file', 'host_key_alias'})
                host = text(endpoint['host'], 253)
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', host):
                        raise ValueError()
                if (type(endpoint['port']) is not int or not 1 <= endpoint['port'] <= 65535
                        or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}', text(endpoint['username'], 64))
                        or not DEVICE_ID.fullmatch(text(endpoint['host_key_alias'], 64))):
                    raise ValueError()
                local_path(endpoint['identity_file'])
                if 'content' in device:
                    content = device['content']
                    fields(content, {'identity_file', 'file_roots', 'codex_workspaces'})
                    local_path(content['identity_file'])
                    for group in ('file_roots', 'codex_workspaces'):
                        if not isinstance(content[group], dict):
                            raise ValueError()
                        root_ids(list(content[group]))
                        for label in content[group].values():
                            text(label, 80)
                if 'tasks' in device:
                    tasks = device['tasks']
                    fields(tasks, {'identity_file', 'workspaces'})
                    local_path(tasks['identity_file'])
                    if not isinstance(tasks['workspaces'], dict):
                        raise ValueError()
                    root_ids(list(tasks['workspaces']))
                    for label in tasks['workspaces'].values():
                        text(label, 80)
            return data
        except (OSError, ValueError, TypeError, KeyError, Fault) as exc:
            raise Fault('ssh_inventory_unavailable', 403) from exc


def limit_policy_deadline(expiry, *deadlines):
    """Apply operator expiry only when the policy specifies a deadline."""
    maximum = min(deadlines)
    return min(maximum, expiry) if expiry is not None else maximum


class Grants:
    def __init__(self, path, allowed_chats, clock=time.time):
        self.path, self.allowed_chats, self.clock = Path(path), allowed_chats, clock

    def load(self):
        try:
            data = read_document(self.path)
            fields(data, {'version', 'principal_id', 'expires_at', 'grants'})
            expiry = data['expires_at']
            if (type(data['version']) is not int or data['version'] != 1
                    or data['principal_id'] != 'oauth:owner'
                    or (expiry is not None and (type(expiry) is not int or expiry < 1 or expiry <= self.clock()))
                    or not isinstance(data['grants'], list)
                    or len(data['grants']) > 128):
                raise ValueError()
            seen = set()
            for grant in data['grants']:
                fields(grant, {'chat_id', 'device_id', 'capabilities'}, {'file_roots', 'codex_workspaces', 'task_workspaces'})
                pair = (grant['chat_id'], grant['device_id'])
                if (grant['chat_id'] not in self.allowed_chats or not DEVICE_ID.fullmatch(grant['device_id'])
                        or pair in seen or not isinstance(grant['capabilities'], list)
                        or not set(grant['capabilities']) <= OPERATIONS | CONTENT_OPERATIONS | TASK_OPERATIONS | TASK_FILE_OPERATIONS
                        or len(set(grant['capabilities'])) != len(grant['capabilities'])):
                    raise ValueError()
                seen.add(pair)
                root_ids(grant.get('file_roots', [])); root_ids(grant.get('codex_workspaces', []))
                root_ids(grant.get('task_workspaces', []))
            return data
        except (OSError, ValueError, TypeError, KeyError, Fault) as exc:
            raise Fault('ssh_grants_unavailable', 403) from exc


def public_device(device, capabilities):
    return {key: device[key] for key in ('id', 'display_name', 'aliases', 'hostname', 'platform')} | {
        'capabilities': sorted(capabilities),
        'enrollment_state': device.get('enrollment_state', 'ready'),
        'connection_status': 'pending_enrollment' if device.get('enrollment_state') == 'pending' else 'not_checked'}


def resolve_device(devices, selector):
    try:
        selector = text(selector, 253).casefold()
    except ValueError as exc:
        raise Fault('ssh_invalid_device_selector') from exc
    # IDs have priority; duplicate human aliases must never pick a random host.
    exact = [d for d in devices if d['id'].casefold() == selector]
    matches = exact or [d for d in devices if selector in {
        value.casefold() for value in (d['display_name'], d['hostname'], *d['aliases']) if value is not None}]
    if len(matches) != 1:
        raise Fault('ssh_device_ambiguous' if matches else 'ssh_device_not_found', 409 if matches else 404)
    return matches[0]


def bounded_process(argv, payload, timeout=18, *, max_output=65536):
    """Never retain arbitrary remote stdout/stderr beyond the protocol limits."""
    if type(max_output) is not int or not 65536 <= max_output <= MAX_ENVELOPE:
        raise Fault('ssh_response_limit_invalid', 500)
    try:
        process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except OSError as exc:
        raise Fault('ssh_client_unavailable', 503) from exc
    output, errors, overflow, io_failed = bytearray(), bytearray(), threading.Event(), threading.Event()
    def reader(stream, target, limit):
        try:
            while True:
                part = stream.read(1024)
                if not part:
                    return
                if len(target) + len(part) > limit:
                    overflow.set()
                    process.kill()
                    return
                target.extend(part)
        except OSError:
            io_failed.set()
        finally:
            stream.close()
    def writer():
        try:
            process.stdin.write(payload); process.stdin.flush()
        except (OSError, ValueError):
            pass
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass
    threads = [threading.Thread(target=reader, args=(process.stdout, output, max_output), daemon=True),
               threading.Thread(target=reader, args=(process.stderr, errors, 8192), daemon=True),
               threading.Thread(target=writer, daemon=True)]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill(); process.wait(timeout=3)
    for thread in threads:
        thread.join(timeout=2)
    if any(thread.is_alive() for thread in threads) or io_failed.is_set():
        raise Fault('ssh_transport_failed', 502)
    if timed_out:
        raise Fault('ssh_connection_timeout', 504)
    if overflow.is_set():
        raise Fault('ssh_response_too_large', 502)
    if process.returncode:
        message = errors.decode('utf-8', 'replace').casefold()
        if 'host key verification failed' in message or 'remote host identification has changed' in message:
            raise Fault('ssh_host_key_rejected', 403)
        if 'permission denied' in message:
            raise Fault('ssh_authentication_failed', 403)
        if 'connection refused' in message or 'no route to host' in message:
            raise Fault('ssh_connection_unavailable', 503)
        if 'timed out' in message:
            raise Fault('ssh_connection_timeout', 504)
        raise Fault('ssh_connection_failed', 502)
    return bytes(output)


def validate_result(raw, device, operation):
    try:
        data = decode(raw)
        extra = {'system'} if operation == 'system.summary' else {'disks'} if operation == 'disks.usage' else set()
        fields(data, {'schema_version', 'operation', 'sampled_at', 'hostname', 'platform'} | extra)
        if (type(data['schema_version']) is not int or data['schema_version'] != 1
                or data['operation'] != operation or data['platform'] != device['platform']):
            raise ValueError()
        if text(data['hostname'], 253).casefold() != device['hostname'].casefold():
            raise Fault('ssh_device_identity_mismatch', 502)
        sampled = datetime.fromisoformat(text(data['sampled_at'], 50).replace('Z', '+00:00'))
        if sampled.tzinfo is None or abs(sampled.utcoffset().total_seconds()) > 86400:
            raise ValueError()
        if operation == 'system.summary':
            fields(data['system'], {'release', 'cpu_count'})
            text(data['system']['release'], 256)
            count = data['system']['cpu_count']
            if type(count) is not int or not 1 <= count <= 65536:
                raise ValueError()
        if operation == 'disks.usage':
            if (not isinstance(data['disks'], list) or len(data['disks']) != len(device['disk_paths'])
                    or [d['mount'] for d in data['disks']] != device['disk_paths']):
                raise ValueError()
            for disk in data['disks']:
                fields(disk, {'mount', 'total_bytes', 'free_bytes', 'error'})
                if disk['error'] == 'unavailable':
                    if disk['total_bytes'] is not None or disk['free_bytes'] is not None:
                        raise ValueError()
                elif (disk['error'] is not None or any(type(disk[k]) is not int for k in ('total_bytes', 'free_bytes'))
                      or not 0 <= disk['free_bytes'] <= disk['total_bytes'] <= 2**63 - 1):
                    raise ValueError()
        return data
    except (ValueError, TypeError, KeyError, AttributeError, Fault) as exc:
        if isinstance(exc, Fault) and exc.code == 'ssh_device_identity_mismatch':
            raise
        raise Fault('ssh_invalid_probe_response', 502) from exc


class SSHTransport:
    def __init__(self, runner=bounded_process):
        self.runner = runner

    def _request(self, inventory, device, payload, command, identity_file, *, max_output=None):
        if device.get('enrollment_state', 'ready') != 'ready':
            raise Fault('ssh_device_enrollment_pending', 412)
        endpoint = device['endpoint']
        for name in (inventory['ssh_executable'], inventory['known_hosts_file'], identity_file):
            if Path(name).is_symlink() or not Path(name).is_file():
                raise Fault('ssh_connection_material_unavailable', 503)
        if os.name != 'nt' and Path(identity_file).stat().st_mode & 0o077:
            raise Fault('ssh_identity_permissions_invalid', 403)
        argv = [inventory['ssh_executable'], '-F', 'none', '-T', '-i', identity_file,
                '-p', str(endpoint['port']), '-l', endpoint['username']]
        options = {'BatchMode': 'yes', 'IdentitiesOnly': 'yes', 'IdentityAgent': 'none',
                   'PreferredAuthentications': 'publickey', 'StrictHostKeyChecking': 'yes',
                   'UserKnownHostsFile': '"' + inventory['known_hosts_file'].replace('\\', '/').replace('"', '\\"') + '"',
                   'GlobalKnownHostsFile': 'NUL' if os.name == 'nt' else '/dev/null',
                   'HostKeyAlias': endpoint['host_key_alias'], 'UpdateHostKeys': 'no',
                   'VerifyHostKeyDNS': 'no', 'ConnectTimeout': '5', 'ConnectionAttempts': '1',
                   'ServerAliveInterval': '5', 'ServerAliveCountMax': '1',
                   'ClearAllForwardings': 'yes', 'ForwardAgent': 'no', 'ForwardX11': 'no',
                   'PermitLocalCommand': 'no', 'LogLevel': 'ERROR'}
        for name, value in options.items():
            argv.extend(['-o', name + '=' + value])
        argv.extend(['--', endpoint['host'], command])
        return self.runner(argv, payload) if max_output is None else self.runner(argv, payload, max_output=max_output)

    def query(self, inventory, device, operation):
        payload = canonical({'operation': operation, 'disk_paths': device['disk_paths']}).encode('utf-8')
        raw = self._request(inventory, device, payload, remote_command(device), device['endpoint']['identity_file'])
        return validate_result(raw, device, operation)

    def content(self, inventory, device, operation, args):
        if operation not in CONTENT_OPERATIONS or 'content' not in device:
            raise Fault('ssh_content_not_configured', 403)
        raw = self._request(inventory, device, canonical({'operation': operation, 'args': args}).encode('utf-8'),
                            'dot4qq-ssh-content-read', device['content']['identity_file'])
        try:
            data = decode(raw)
            if set(data) == {'error', 'status'}:
                if (isinstance(data['error'], str) and re.fullmatch(r'(?:ssh|codex)_[a-z_]{1,80}', data['error'])
                        and type(data['status']) is int and 400 <= data['status'] <= 599):
                    raise Fault(data['error'], data['status'])
                raise ValueError()
            fields(data, {'schema_version', 'operation', 'device_id', 'hostname', 'sampled_at', 'read_only', 'result'})
            if (type(data['schema_version']) is not int or data['schema_version'] != 1 or data['read_only'] is not True
                    or data['operation'] != operation or data['device_id'] != device['id']
                    or data['hostname'].casefold() != device['hostname'].casefold()
                    or datetime.fromisoformat(data['sampled_at']).tzinfo is None
                    or not isinstance(data['result'], dict)):
                raise ValueError()
            validate_content_result(operation, data['result'], args)
            return data
        except Fault:
            raise
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise Fault('ssh_invalid_content_response', 502) from exc

    def task(self, inventory, device, operation, args):
        if operation not in TASK_OPERATIONS or 'tasks' not in device:
            raise Fault('ssh_task_not_configured', 403)
        raw = self._request(inventory, device, canonical({'operation': operation, 'args': args}).encode(),
                            'dot4qq-ssh-task', device['tasks']['identity_file'])
        return validate_task_envelope(raw, device, operation, args)

    def task_files(self, inventory, device, operation, args):
        if operation not in TASK_FILE_OPERATIONS or 'tasks' not in device:
            raise Fault('ssh_task_not_configured', 403)
        raw = self._request(inventory, device, canonical({'operation': operation, 'args': args}).encode(),
            'dot4qq-ssh-task', device['tasks']['identity_file'],
            max_output=MAX_ENVELOPE if operation == 'tasks.files.read' else None)
        return validate_task_files(raw, device, operation, args)
