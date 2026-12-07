"""Inspect or change media permissions. Fixed-device grants are restricted to the verified Weixin owner."""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dot4qq_core.weixin_binding import Binding
from dot4qq_core.weixin_permissions import (FAMILY_MEDIA_RECEIVE, FAMILY_MEDIA_SEND, MEDIA_KINDS,
                                           MediaPermissions, permission_path)
from dot4qq_core.ssh_devices import Grants, Inventory
from dot4qq_core.ssh_probe import OPERATIONS as PROBES

TRIAL_OPERATIONS = {'tasks.workspaces.list', 'tasks.submit', 'tasks.read', 'tasks.cancel'}


def write_policy(path, binding_file, binding, document):
    existing = path.stat() if path.exists() else None
    directory = path.parent.stat()
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.weixin-permissions-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            if os.name == 'posix' and os.geteuid() == 0:
                os.fchown(stream.fileno(), existing.st_uid if existing else directory.st_uid,
                          existing.st_gid if existing else directory.st_gid)
            if os.name == 'posix':
                os.fchmod(stream.fileno(), stat.S_IMODE(existing.st_mode) if existing else 0o600)
            json.dump(document, stream)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        if Binding.load(binding_file) != binding:
            raise ValueError('weixin_binding_changed_during_permission_update')
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def device_policy(path, inventory, binding_file, binding, args):
    path = path.absolute()
    if path.resolve() != path or path.exists() and not path.is_file():
        raise ValueError('invalid_weixin_device_grants_path')
    current = (Grants(path, {binding.chat_id}).load() if path.exists() else
               {'version': 1, 'principal_id': binding.principal, 'expires_at': None, 'grants': []})
    if args.query_device is args.codex_trial_device is None:
        return current['grants']
    devices = {device['id']: device for device in Inventory(inventory).load()['devices']}
    old = current['grants']
    query = (set(args.query_device) if args.query_device is not None else
             {g['device_id'] for g in old if set(g['capabilities']) & PROBES})
    tasks = (set(args.codex_trial_device) if args.codex_trial_device is not None else
             {g['device_id'] for g in old if g.get('task_workspaces')})
    if (not query | tasks <= devices.keys()
            or any('trial' not in devices[d].get('tasks', {}).get('workspaces', {}) for d in tasks)):
        raise ValueError('weixin_device_or_trial_workspace_unknown')
    grants = [{'chat_id': binding.chat_id, 'device_id': d,
               'capabilities': sorted((PROBES if d in query else set()) | (TRIAL_OPERATIONS if d in tasks else set()))}
              | ({'task_workspaces': ['trial']} if d in tasks else {})
              for d in sorted(query | tasks)]
    write_policy(path, binding_file, binding, current | {'grants': grants})
    return grants


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['show', 'set'])
    parser.add_argument('--directory', required=True, type=Path)
    parser.add_argument('--receive', choices=sorted(MEDIA_KINDS), nargs='*')
    parser.add_argument('--send', choices=sorted(MEDIA_KINDS), nargs='*')
    parser.add_argument('--ssh-grants', type=Path)
    parser.add_argument('--ssh-inventory', type=Path)
    parser.add_argument('--query-device', metavar='DEVICE_ID', nargs='*')
    parser.add_argument('--codex-trial-device', metavar='DEVICE_ID', nargs='*')
    args = parser.parse_args()
    directory = args.directory.absolute()
    if directory.resolve() != directory:
        raise ValueError('invalid_weixin_private_directory')
    binding_file = directory / 'binding.private.json'
    path = permission_path(binding_file)
    if path.is_symlink() or path.exists() and not path.is_file():
        raise ValueError('invalid_weixin_media_permissions_path')
    binding = Binding.load(binding_file)
    update_media = args.receive is not None or args.send is not None
    update_devices = args.query_device is not None or args.codex_trial_device is not None
    if binding.role == 'family':
        if update_devices or args.ssh_grants or args.ssh_inventory:
            parser.error('family bindings cannot use SSH, device or Codex grants')
        if set(args.receive or ()) - (FAMILY_MEDIA_RECEIVE | {'file'}) or set(args.send or ()) - (FAMILY_MEDIA_SEND | {'file'}):
            parser.error('family bindings can receive photos, voice and documents, and send images and documents')
    policy = MediaPermissions.load(binding_file, binding.generation, role=binding.role, family_documents=True)
    if update_devices and not (args.ssh_grants and args.ssh_inventory):
        parser.error('device changes need --ssh-grants and --ssh-inventory')
    if args.action == 'show' and (update_media or update_devices):
        parser.error('show does not change permissions')
    if args.action == 'set' and not (update_media or update_devices):
        parser.error('set requires at least one permission option')
    grants = device_policy(args.ssh_grants, args.ssh_inventory, binding_file, binding, args) if args.ssh_grants else []
    if update_media:
        policy = MediaPermissions(policy.receive if args.receive is None else frozenset(args.receive),
                                  policy.send if args.send is None else frozenset(args.send))
        write_policy(path, binding_file, binding, policy.document(binding.generation))
    print(json.dumps({'role': binding.role, 'receive': sorted(policy.receive), 'send': sorted(policy.send),
                      'visitors_enabled': False,
                      'device_permissions': [{k: v for k, v in g.items() if k != 'chat_id'} for g in grants]}))


if __name__ == '__main__':
    main()
