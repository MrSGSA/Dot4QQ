"""Local, explicit pairing after official QR login; never print Weixin tokens."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'integration/production'))
from dot4qq_core.weixin_binding import Binding, FAMILY_ADAPTER_PREFIX, FAMILY_PRINCIPAL_PREFIX, identifier
from dot4qq_weixin_gateway.state import private_json


def scan_account(config_file, adapter_id):
    """Read only the selected adapter's saved QR result; no config is copied."""
    path = Path(config_file)
    if path.is_symlink() or path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError('invalid_private_gateway_configuration')
    value = json.loads(path.read_text(encoding='utf-8-sig'))
    platforms = value.get('platform', [])
    entries = [p for p in platforms if isinstance(p, dict) and p.get('id') == adapter_id and p.get('type') == 'weixin_oc']
    if len(entries) != 1 or not entries[0].get('weixin_oc_token'):
        raise ValueError('official_QR_login_not_saved_for_selected_adapter')
    return identifier(entries[0].get('weixin_oc_account_id'))


def private_directory(directory):
    path = Path(directory).resolve()
    if path.is_relative_to(ROOT) or path.is_symlink():
        raise ValueError('pairing_data_must_be_outside_the_Git_worktree')
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def begin(directory, config, adapter_id):
    path = private_directory(directory)
    account = scan_account(config, adapter_id)
    phrase = '/dot-bind ' + secrets.token_urlsafe(24)
    request = {'schema_version': 1, 'request_id': secrets.token_hex(16),
        'adapter_id': identifier(adapter_id), 'account_id': account,
        'expires_at': int(time.time()) + 600, 'message_sha256': hashlib.sha256(phrase.encode()).hexdigest()}
    private_json(path / 'pairing.private.json', request)
    fd = os.open(path / 'pairing-message.private.txt', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(phrase)
    phase = 'await_family_message' if adapter_id.startswith(FAMILY_ADAPTER_PREFIX) else 'await_owner_message'
    return {'phase': phase, 'private_message_file': str(path / 'pairing-message.private.txt'),
            'expires_at': request['expires_at'], 'Ruby_triggered': False}


def confirm(directory, config, fingerprint):
    path = private_directory(directory)
    request = json.loads((path / 'pairing.private.json').read_text(encoding='utf-8'))
    candidate = json.loads((path / 'candidate.private.json').read_text(encoding='utf-8'))
    material = {key: value for key, value in candidate.items() if key != 'fingerprint'}
    observed = hashlib.sha256(json.dumps(material, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()[:24]
    if (request['expires_at'] <= time.time() or candidate['request_id'] != request['request_id']
            or candidate['fingerprint'] != fingerprint or observed != fingerprint or candidate['adapter_id'] != request['adapter_id']
            or candidate['account_id'] != request['account_id']
            or candidate['account_id'] != scan_account(config, request['adapter_id'])):
        raise ValueError('pairing_not_verified_or_request_expired')
    generation = secrets.token_hex(16)
    principal = FAMILY_PRINCIPAL_PREFIX + generation if candidate['adapter_id'].startswith(FAMILY_ADAPTER_PREFIX) else 'oauth:owner'
    binding = Binding(**{k: candidate[k] for k in ('adapter_id', 'account_id', 'user_id', 'session_id')},
                      generation=generation, expires_at=None, principal=principal)
    private_json(path / 'binding.private.json', binding.document())
    # Bootstrap proof is one-use. Active bindings are never overwritten or auto-rebound.
    (path / 'pairing-message.private.txt').unlink()
    (path / 'pairing.private.json').unlink()
    return {'phase': 'bound', 'chat_id': binding.chat_id, 'binding_file': str(path / 'binding.private.json'),
            'expires_at': binding.expires_at, 'role': binding.role, 'QQ_permissions_inherited': False}


def revoke_family(directory):
    path = Path(directory).absolute()
    if not path.is_dir() or path.resolve() != path:
        raise ValueError('invalid_private_weixin_family_directory')
    file = private_directory(path) / 'binding.private.json'
    if Binding.load(file).role != 'family':
        raise ValueError('weixin_family_binding_required')
    file.unlink()
    return {'phase': 'revoked', 'role': 'family'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    start = sub.add_parser('begin'); start.add_argument('--directory', required=True)
    start.add_argument('--gateway-config', required=True); start.add_argument('--adapter-id', required=True)
    inspect = sub.add_parser('inspect'); inspect.add_argument('--directory', required=True)
    finish = sub.add_parser('confirm'); finish.add_argument('--directory', required=True)
    finish.add_argument('--gateway-config', required=True); finish.add_argument('--fingerprint', required=True)
    revoke = sub.add_parser('revoke-family'); revoke.add_argument('--directory', required=True)
    args = parser.parse_args()
    if args.action == 'begin':
        result = begin(args.directory, args.gateway_config, args.adapter_id)
    elif args.action == 'confirm':
        result = confirm(args.directory, args.gateway_config, args.fingerprint)
    elif args.action == 'revoke-family':
        result = revoke_family(args.directory)
    else:
        path = private_directory(args.directory)
        # Operator-local identity evidence, not model input or a nickname.
        result = json.loads((path / 'candidate.private.json').read_text(encoding='utf-8'))
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
