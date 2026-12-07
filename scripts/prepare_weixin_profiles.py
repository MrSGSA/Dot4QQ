"""Prepare independent credentials and paths for the unified Weixin listeners."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'integration/production')]
from scripts.init_config import HTTPS_ORIGIN
from dot4qq_core.weixin_binding import FAMILY_ADAPTER_PREFIX
from dot4qq_weixin_gateway.state import private_json


SLOTS = ('parent-a', 'parent-b')


def prepare(state, *, owner_origin, family_origin, slots, media):
    state = state.resolve()
    env = state / 'mcp.env'
    if state.is_relative_to(ROOT) or not env.is_file() or env.is_symlink():
        raise ValueError('先在 Git 工作树之外运行 init_config.py')
    base = next((line.partition('=')[2].strip("'") for line in env.read_text(encoding='utf-8').splitlines()
                 if line.startswith('PUBLIC_BASE_URL=')), '')
    origins = (base, owner_origin, family_origin)
    if len(set(origins)) != 3 or any(not HTTPS_ORIGIN.fullmatch(value) for value in origins):
        raise ValueError('主入口、主人微信和家人兼容入口需要三个独立 HTTPS 域名')
    if not slots or len(set(slots)) != len(slots) or any(slot not in SLOTS for slot in slots):
        raise ValueError('家人配置槽位是 parent-a 或 parent-b')
    target = state / 'unified.private.json'
    gateway = state / 'gateway' / 'weixin'
    if target.exists() or target.is_symlink() or gateway.exists() or gateway.is_symlink():
        raise ValueError('请使用尚未初始化微信的配置目录')
    if os.name == 'posix':
        state.chmod(0o700)

    def profile(directory, role, origin, db):
        directory.mkdir(parents=True, mode=0o700)
        (directory / 'binding').mkdir(mode=0o700)
        secrets_for_role = {key: secrets.token_urlsafe(40) for key in (
            'MCP_TOKEN', 'INGEST_TOKEN', 'ADMIN_TOKEN', 'OAUTH_LOGIN_PASSWORD', 'DOT4QQ_WEIXIN_BRIDGE_TOKEN',
        )}
        gateway_settings = {'bridge_token': secrets_for_role['DOT4QQ_WEIXIN_BRIDGE_TOKEN']}
        if role == 'family':
            gateway_settings.update(enabled=False, media_enabled=media, documents_enabled=media)
        private_json(directory / 'gateway.private.json', gateway_settings)
        binding = '/run/dot4qq/' + (directory / 'binding' / 'binding.private.json').relative_to(state).as_posix()
        return secrets_for_role | {
            'DB_PATH': '/data/' + db,
            'PUBLIC_BASE_URL': origin,
            'ALLOWED_CHAT_IDS': 'weixin-bound',
            'ALLOWED_SENDER_IDS': 'weixin-bound',
            'CALLBACK_HOST_ALLOWLIST': 'connectors.api.openai.com',
            'DOT4QQ_WEIXIN_ONLY': '1',
            'DOT4QQ_WEIXIN_ENABLED': '1',
            'DOT4QQ_WEIXIN_ROLE': role,
            'DOT4QQ_WEIXIN_BINDING': binding,
            'DOT4QQ_WEIXIN_MEDIA_ENABLED': str(int(media)),
            'DOT4QQ_WEIXIN_DOCUMENTS_ENABLED': str(int(media and role == 'family')),
            'DOT4QQ_WEIXIN_DEVICES_ENABLED': '0',
        }

    owner = profile(gateway, 'owner', owner_origin, 'weixin-owner.sqlite3')
    family = {slot: profile(gateway / 'family' / slot, 'family', family_origin, f'weixin-{slot}.sqlite3') for slot in slots}
    private_json(target, {'owner_weixin': owner, 'family': {'connection_slot': slots[0], 'members': family}})
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', required=True, type=Path)
    parser.add_argument('--owner-weixin-origin', required=True)
    parser.add_argument('--family-origin', required=True)
    parser.add_argument('--family-slots', nargs='+', choices=SLOTS, default=['parent-a'])
    parser.add_argument('--media', action='store_true')
    args = parser.parse_args()
    try:
        path = prepare(args.state_dir, owner_origin=args.owner_weixin_origin,
                       family_origin=args.family_origin, slots=args.family_slots, media=args.media)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(path)
    print('主人适配器 ID：ruby-weixin')
    for slot in args.family_slots:
        print(f'家人适配器 ID：{FAMILY_ADAPTER_PREFIX}{slot}')


if __name__ == '__main__':
    main()
