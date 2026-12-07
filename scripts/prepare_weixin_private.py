"""Create NEW private trial state and secrets, never copy QQ state or print secrets."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / 'integration/production'))
from dot4qq_core.weixin_binding import FAMILY_ADAPTER_PREFIX, FAMILY_SLOT
from dot4qq_weixin_gateway.state import private_json


def prepare(directory, origin, family_slot=None):
    path = Path(directory).absolute()
    if path.exists() or path.is_symlink():
        raise ValueError('refuse_to_overwrite_existing_private_state')
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+', origin):
        raise ValueError('new_public_HTTPS_origin_required')
    if family_slot is not None and (not FAMILY_SLOT.fullmatch(family_slot) or path.name != family_slot):
        raise ValueError('family_directory_must_match_slot_name')
    if any((parent / '.git').exists() for parent in [path.parent, *path.parents]):
        raise ValueError('private_state_must_be_outside_Git_checkouts')
    path.mkdir(parents=True, mode=0o700)
    directories = ('mcp', 'binding') if family_slot else ('mcp', 'binding')
    for name in directories:
        (path / name).mkdir(mode=0o700)
    if os.name == 'posix' and os.geteuid() == 0:
        for name in ('mcp', 'binding'):
            os.chown(path / name, 10001, 10001)
    values = {name: secrets.token_urlsafe(40) for name in ('MCP_TOKEN', 'INGEST_TOKEN', 'ADMIN_TOKEN',
              'OAUTH_LOGIN_PASSWORD', 'DOT4QQ_WEIXIN_BRIDGE_TOKEN')}
    values.update(PUBLIC_BASE_URL=origin, ALLOWED_CHAT_IDS='unused-weixin-only',
        ALLOWED_SENDER_IDS='unused-weixin-only', CALLBACK_HOST_ALLOWLIST='connectors.api.openai.com',
        DOT4QQ_WEIXIN_ENABLED='0', DOT4QQ_WEIXIN_ONLY='1',
        WEIXIN_PRIVATE_ROOT=path.as_posix(), WEIXIN_PRIVATE_ENV=(path / 'trial.private.env').as_posix())
    if family_slot:
        values.update(DOT4QQ_WEIXIN_ROLE='family', DOT4QQ_WEIXIN_MEDIA_ENABLED='0',
                      DOT4QQ_WEIXIN_DOCUMENTS_ENABLED='0',
                      DOT4QQ_WEIXIN_DEVICES_ENABLED='0', WEIXIN_FAMILY_SLOT=family_slot)
        private_json(path / 'gateway.private.json', {'enabled': False, 'media_enabled': False, 'documents_enabled': False,
                     'bridge_token': values['DOT4QQ_WEIXIN_BRIDGE_TOKEN']})
    fd = os.open(path / 'trial.private.env', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        for key, value in values.items():
            if "'" in value or '\n' in value or '\r' in value:
                raise ValueError('unsupported_private_environment_value')
            stream.write(key + "='" + value + "'\n")
    result = {'directory': str(path), 'private_env': str(path / 'trial.private.env'), 'default_enabled': False}
    if family_slot:
        result.update(role='family', adapter_id=FAMILY_ADAPTER_PREFIX + family_slot)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', required=True); parser.add_argument('--origin', required=True)
    parser.add_argument('--family-slot')
    args = parser.parse_args()
    print(json.dumps(prepare(args.directory, args.origin, args.family_slot)))
