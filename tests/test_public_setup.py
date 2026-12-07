import asyncio
import importlib
import json
import logging
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock, Mock

from fastapi.testclient import TestClient

from app.service import Settings, create_app
from scripts.init_config import configure
from scripts.prepare_weixin_profiles import prepare


def read_env(path):
    return {key: value.strip("'") for key, value in (
        entry.split('=', 1) for entry in path.read_text(encoding='utf-8').splitlines()
    )}


def test_generated_demo_starts_with_private_tokens(tmp_path, monkeypatch):
    state = configure(tmp_path / 'demo')
    values = read_env(state / 'mcp.env')
    assert Path(values['DOT4QQ_ENV_FILE']) == state / 'mcp.env'
    assert values['DOT4QQ_BRIDGE_ENABLED'] == '0'
    secrets = {values[key] for key in ('MCP_TOKEN', 'INGEST_TOKEN', 'ADMIN_TOKEN', 'DOT4QQ_BRIDGE_TOKEN')}
    assert len(secrets) == 4 and all(len(secret) >= 32 for secret in secrets)
    monkeypatch.setenv('DOT4QQ_BRIDGE_ENABLED', '0')
    with TestClient(create_app(Settings.from_env(values | {'DB_PATH': str(state / 'demo.sqlite3')}))) as client:
        assert client.get('/healthz').json()['ok']
        assert client.get('/bridge/health').status_code == 404
        assert client.get('/admin/state').status_code == 401


def test_generated_gateways_use_distinct_credentials_and_opt_in(tmp_path):
    state = configure(tmp_path / 'public-install', owner='10001', bot='10002', origin='https://dot4qq.example.test')
    result = prepare(state, owner_origin='https://wx-owner.example.test', family_origin='https://wx-family.example.test',
                     slots=['parent-a', 'parent-b'], media=True)
    config = json.loads(result.read_text(encoding='utf-8'))
    profiles = {'owner': config['owner_weixin']} | config['family']['members']
    source = read_env(state / 'mcp.env')
    expected = {source['DOT4QQ_BRIDGE_TOKEN']}
    qq = read_env(state / 'gateway-qq.env')
    assert qq['DOT4QQ_BRIDGE_TOKEN'] == source['DOT4QQ_BRIDGE_TOKEN']
    assert qq['DOT4QQ_CHAT_ID'] == source['DOT4QQ_QQ_CHAT_ID'] == 'qq-private-10001'
    for role, profile in profiles.items():
        directory = state / 'gateway' / 'weixin'
        if role != 'owner':
            directory = directory / 'family' / role
        gateway = json.loads((directory / 'gateway.private.json').read_text(encoding='utf-8'))
        token = profile['DOT4QQ_WEIXIN_BRIDGE_TOKEN']
        assert token == gateway['bridge_token'] and token not in expected
        expected.add(token)
        assert profile['DOT4QQ_WEIXIN_DEVICES_ENABLED'] == '0'
        assert f"/run/dot4qq/{directory.relative_to(state).as_posix()}/binding/binding.private.json" == profile['DOT4QQ_WEIXIN_BINDING']
        if role != 'owner':
            assert gateway['enabled'] is False
        assert not (directory / 'binding' / 'binding.private.json').exists()


def test_configured_qq_gateway_loads_the_sdk_and_only_queues_the_owner(tmp_path, monkeypatch):
    state = configure(tmp_path / 'gateway', owner='10001', bot='10002')
    for key, value in read_env(state / 'gateway-qq.env').items():
        monkeypatch.setenv(key, value)
    namespace = 'fixture_qq_gateway'
    monkeypatch.setenv('DOT4QQ_GATEWAY_MODULE', namespace)
    monkeypatch.setenv('DOT4QQ_GATEWAY_READY_HOOK', 'on_gateway_loaded')
    monkeypatch.setenv('DOT4QQ_GATEWAY_DATA_DIR', str(state / 'gateway'))

    class Filter:
        EventMessageType = SimpleNamespace(PRIVATE_MESSAGE=1, ALL=2)

        @staticmethod
        def on_gateway_loaded():
            return lambda function: function

        @staticmethod
        def event_message_type(*args, **kwargs):
            return lambda function: function

    class Plugin:
        def __init__(self, context):
            self.context = context

    for suffix, attributes in (
        ('', {}),
        ('.api', {'logger': logging.getLogger(namespace)}),
        ('.api.event', {'filter': Filter}),
        ('.api.star', {'Context': object, 'Star': Plugin}),
    ):
        module = ModuleType(namespace + suffix)
        vars(module).update(attributes)
        monkeypatch.setitem(sys.modules, module.__name__, module)
    name = 'dot4qq_qq_gateway.main'
    monkeypatch.delitem(sys.modules, name, raising=False)
    plugin = importlib.import_module(name).Dot4QQBridge(SimpleNamespace())
    try:
        assert plugin.enabled
        plugin._ensure_worker = AsyncMock()
        event = SimpleNamespace(
            get_platform_name=lambda: 'aiocqhttp', get_self_id=lambda: '10002',
            get_sender_id=lambda: '10003', is_private_chat=lambda: True,
            stop_event=Mock(), bot=None, message_str='synthetic private message',
            message_obj=SimpleNamespace(message_id='fixture-message', raw_message={}),
            unified_msg_origin='fixture-origin',
        )
        asyncio.run(plugin.on_private(event))
        event.stop_event.assert_not_called()
        event.get_sender_id = lambda: '10001'
        asyncio.run(plugin.on_private(event))
        event.stop_event.assert_called_once()
        with plugin._db() as db:
            assert db.execute('SELECT COUNT(*) FROM inbound_spool').fetchone()[0] == 1
    finally:
        sys.modules.pop(name, None)
