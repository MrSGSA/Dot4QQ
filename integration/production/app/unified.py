"""Run the owner and family MCP connections in one service using their existing origins."""
from __future__ import annotations

from contextlib import AsyncExitStack, ExitStack, asynccontextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
import socket

from fastapi import FastAPI
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
import uvicorn

from .oauth import FAMILY_OAUTH_PREFIX
from .service import Db, Settings, create_app
from .weixin import Weixin
from .weixin_family import FamilyMember, WeixinFamily


OWNER_PORT = 8000
WEIXIN_COMPATIBILITY_PORT = 8001
FAMILY_PORT = 8002


class UnifiedMCP:
    def __init__(self, owner, weixin, family, family_account, slots):
        self.listeners = {OWNER_PORT: owner, WEIXIN_COMPATIBILITY_PORT: weixin, FAMILY_PORT: family}
        self.family_account = family_account
        self.family_aliases = {f'weixin-family-{slot}': slot for slot in slots}

        @asynccontextmanager
        async def lifespan(_app):
            async with AsyncExitStack() as stack:
                for application in self.listeners.values():
                    await stack.enter_async_context(application.router.lifespan_context(application))
                yield

        self.lifecycle = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'lifespan':
            await self.lifecycle(scope, receive, send)
            return
        if scope['type'] == 'websocket':
            await send({'type': 'websocket.close', 'code': 1008})
            return

        port = (scope.get('server') or ('', 0))[1]
        application = self.listeners.get(port)
        if port == OWNER_PORT and scope['path'] == '/mcp':
            authorization = Headers(scope=scope).get('authorization', '')
            if authorization.startswith('Bearer ' + FAMILY_OAUTH_PREFIX):
                application = self.family_account
        elif port == OWNER_PORT and scope['path'].startswith('/weixin/'):
            # The message gateway aliases share port 8000. Each bridge still verifies its own secret.
            host = Headers(scope=scope).get('host', '').split(':', 1)[0].lower()
            if host == 'weixin-mcp':
                application = self.listeners[WEIXIN_COMPATIBILITY_PORT]
            elif slot := self.family_aliases.get(host):
                application = self.listeners[FAMILY_PORT]
                prefix = '/members/' + slot
                scope = scope | {'path': prefix + scope['path'],
                                 'raw_path': prefix.encode() + scope.get('raw_path', scope['path'].encode())}
        if application is None:
            application = JSONResponse({'error': 'Unknown MCP listener'}, status_code=404)
        await application(scope, receive, send)


def create_unified_app(config=None, *, settings=None, sender=None):
    if config is None:
        config = json.loads(Path(os.environ['DOT4QQ_UNIFIED_CONFIG']).read_text(encoding='utf-8'))
    owner_cfg = settings or Settings.from_env()
    owner_env = config['owner_weixin']
    member_envs = config['family']['members']
    legacy_slot = config['family']['connection_slot']
    weixin_cfg = Settings.from_env(owner_env)
    member_settings = {slot: Settings.from_env(env) for slot, env in member_envs.items()}
    family_cfg = member_settings[legacy_slot]
    if (owner_env.get('DOT4QQ_WEIXIN_ROLE', 'owner') != 'owner'
            or any(env.get('DOT4QQ_WEIXIN_ROLE') != 'family' for env in member_envs.values())):
        raise ValueError('unified_MCP_requires_explicit_Weixin_roles')
    for env in (owner_env, *member_envs.values()):
        if (env.get('DOT4QQ_WEIXIN_ONLY') != '1' or env.get('DOT4QQ_WEIXIN_ENABLED') != '1'
                or env.get('DOT4QQ_WEIXIN_DEVICES_ENABLED', '0') != '0'):
            raise ValueError('unified_MCP_requires_Weixin_chat_profiles')
    paths = [Path(cfg.db_path).resolve() for cfg in (owner_cfg, weixin_cfg, *member_settings.values())]
    if len(set(paths)) != len(paths):
        raise ValueError('unified_MCP_requires_distinct_channel_ledgers')
    origins = {owner_cfg.oauth_base_url, weixin_cfg.oauth_base_url, family_cfg.oauth_base_url}
    if len(origins) != 3 or '' in origins:
        raise ValueError('unified_MCP_requires_existing_distinct_OAuth_origins')
    secrets = [value for cfg in (owner_cfg, weixin_cfg, *member_settings.values())
               for value in (cfg.admin_token, cfg.ingest_token, cfg.mcp_token, cfg.oauth_login_password)]
    secrets.extend(env['DOT4QQ_WEIXIN_BRIDGE_TOKEN'] for env in (owner_env, *member_envs.values()))
    if qq_bridge := os.getenv('DOT4QQ_BRIDGE_TOKEN'):
        secrets.append(qq_bridge)
    if len(set(secrets)) != len(secrets):
        raise ValueError('unified_MCP_requires_distinct_connection_credentials')

    owner_db, weixin_db = Db(owner_cfg.db_path), Db(weixin_cfg.db_path)
    member_dbs = {slot: Db(cfg.db_path) for slot, cfg in member_settings.items()}
    for db in (owner_db, weixin_db, *member_dbs.values()):
        db.init()

    wx = Weixin(weixin_db, weixin_cfg, env=owner_env, grant_sources=(
        (weixin_db, weixin_cfg.oauth_base_url + '/mcp'), (owner_db, owner_cfg.oauth_base_url + '/mcp')))
    wx.binding()

    family_grants = (
        (member_dbs[legacy_slot], family_cfg.oauth_base_url + '/mcp'),
        (member_dbs[legacy_slot], owner_cfg.oauth_base_url + '/mcp'),
    )
    members = {slot: FamilyMember(member_dbs[slot], member_settings[slot], env=env, grant_sources=family_grants)
               for slot, env in member_envs.items()}
    family = WeixinFamily(members, legacy_slot=legacy_slot)

    family_account_cfg = replace(family_cfg, oauth_base_url=owner_cfg.oauth_base_url,
                                 oauth_client_id=owner_cfg.oauth_client_id, oauth_redirect_uri=owner_cfg.oauth_redirect_uri)
    # The family gateway runs the delivery worker. This second app serves MCP only
    # and shares that gateway's family bindings, ledgers and outbox.
    family_account = create_app(family_account_cfg, sender, weixin=family, expose_qq=False,
                                single_weixin_subscription=True, oauth_prefix=FAMILY_OAUTH_PREFIX,
                                profile_name='Dot4QQ 家人')
    owner = create_app(owner_cfg, sender, weixin=wx, expose_qq=True, single_weixin_subscription=True,
                       family_oauth=family_account.state.oauth_flow, family_catalogue=family,
                       profile_name='Dot4QQ 主人')
    legacy_weixin = create_app(weixin_cfg, sender, weixin=wx, expose_qq=False, single_weixin_subscription=True)
    family_gateway = create_app(family_cfg, sender, weixin=family, expose_qq=False, single_weixin_subscription=True)
    return UnifiedMCP(owner, legacy_weixin, family_gateway, family_account, members)


def main():
    app = create_unified_app()
    with ExitStack() as stack:
        listeners = []
        for port in app.listeners:
            listener = stack.enter_context(socket.socket())
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('0.0.0.0', port))
            listener.listen(2048)
            listeners.append(listener)
        server = uvicorn.Server(uvicorn.Config(app, host='0.0.0.0', access_log=False, proxy_headers=True))
        server.run(sockets=listeners)


if __name__ == '__main__':
    main()
