"""Generate private Dot4QQ server and QQ gateway configuration."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import secrets


ROOT = Path(__file__).resolve().parents[1]
HTTPS_ORIGIN = re.compile(r'https://[a-zA-Z0-9.-]+')
QQ_ID = re.compile(r'[0-9]{5,20}')


def private_dir(raw):
    path = Path(raw).expanduser().resolve()
    if path.is_relative_to(ROOT):
        raise ValueError('请将私有配置放在 Dot4QQ 工作树之外')
    if any(c in path.as_posix() for c in ("'", '\n', '\r')):
        raise ValueError('路径含有配置文件无法表示的字符')
    # A fresh directory prevents replacing an existing deployment.
    path.mkdir(mode=0o700, parents=True)
    return path


def write_env(path, settings):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
        for name, value in settings.items():
            stream.write(f"{name}='{value}'\n")


def configure(path, *, owner=None, bot=None, origin=None):
    if owner or bot:
        if not (QQ_ID.fullmatch(owner or '') and QQ_ID.fullmatch(bot or '') and owner != bot):
            raise ValueError('QQ 接入需要两个不同的数字账号')
    if origin and not HTTPS_ORIGIN.fullmatch(origin):
        raise ValueError('MCP 对外地址需要独立 HTTPS 域名')
    directory = private_dir(path)
    chat_id = f'qq-private-{owner}' if owner else 'demo-chat'
    tokens = {name: secrets.token_urlsafe(40) for name in (
        'MCP_TOKEN', 'INGEST_TOKEN', 'ADMIN_TOKEN', 'OAUTH_LOGIN_PASSWORD', 'DOT4QQ_BRIDGE_TOKEN',
    )}
    settings = tokens | {
        'DOT4QQ_ENV_FILE': (directory / 'mcp.env').as_posix(),
        'DOT4QQ_STATE_DIR': directory.as_posix(),
        'ALLOWED_CHAT_IDS': chat_id,
        'ALLOWED_SENDER_IDS': owner or 'demo-user',
        'PUBLIC_BASE_URL': origin or '',
        'CALLBACK_HOST_ALLOWLIST': 'connectors.api.openai.com' if origin else '',
        'DOT4QQ_BRIDGE_ENABLED': '1' if owner else '0',
        'DOT4QQ_QQ_CHAT_ID': chat_id,
        'DOT4QQ_QQ_OWNER_ID': owner or '',
    }
    write_env(directory / 'mcp.env', settings)
    if owner:
        write_env(directory / 'gateway-qq.env', {
            'DOT4QQ_BACKEND_URL': 'http://mcp:8000',
            'DOT4QQ_BRIDGE_TOKEN': tokens['DOT4QQ_BRIDGE_TOKEN'],
            'DOT4QQ_OWNER_QQ': owner,
            'DOT4QQ_BOT_QQ': bot,
            'DOT4QQ_CHAT_ID': chat_id,
        })
    return directory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', required=True, type=Path)
    parser.add_argument('--qq-owner')
    parser.add_argument('--qq-bot')
    parser.add_argument('--public-origin')
    args = parser.parse_args()
    try:
        directory = configure(args.state_dir, owner=args.qq_owner, bot=args.qq_bot, origin=args.public_origin)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(directory / 'mcp.env')


if __name__ == '__main__':
    main()
