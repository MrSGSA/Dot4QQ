import asyncio
import base64
import hashlib
import importlib
import json
import logging
import os
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from tests.result_samples import png
from tests.support import ROOT
from dot4qq_core.weixin_binding import Binding, FAMILY_ADAPTER_PREFIX, FAMILY_PRINCIPAL_PREFIX
from dot4qq_core.weixin_permissions import MediaPermissions, permission_path


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.binding = Binding('wx-instance', 'scanner-bot@im.bot', 'verified-owner@im.wechat',
            'verified-owner@im.wechat', 'd' * 32, int(time.time()) + 3600)
        self.file = self.base / 'binding.private.json'; self.file.write_text(json.dumps(self.binding.document()))
        class Filter:
            EventMessageType = types.SimpleNamespace(ALL=1)
            @staticmethod
            def on_gateway_loaded(): return lambda fn: fn
            @staticmethod
            def event_message_type(*args, **kwargs): return lambda fn: fn
        modules = {name: types.ModuleType(name) for name in ('fixture_gateway', 'fixture_gateway.api', 'fixture_gateway.api.event', 'fixture_gateway.api.star')}
        modules['fixture_gateway.api'].logger = logging.getLogger('isolated-weixin-tests')
        modules['fixture_gateway.api.event'].filter = Filter; modules['fixture_gateway.api.event'].AstrMessageEvent = object
        modules['fixture_gateway.api.star'].Context = object
        modules['fixture_gateway.api.star'].Star = type('Star', (), {'__init__': lambda self, ctx: setattr(self, 'context', ctx)})
        self.stubs = patch.dict(sys.modules, modules); self.stubs.start(); self.addCleanup(self.stubs.stop)
        sys.modules.pop('dot4qq_weixin_gateway.main', None)
        self.addCleanup(sys.modules.pop, 'dot4qq_weixin_gateway.main', None)
        with patch.dict(os.environ, {'DOT4QQ_GATEWAY_MODULE': 'fixture_gateway',
            'DOT4QQ_GATEWAY_READY_HOOK': 'on_gateway_loaded',
            'DOT4QQ_GATEWAY_DATA_DIR': str(self.base)}):
            self.mod = importlib.import_module('dot4qq_weixin_gateway.main')
        self.env = patch.dict(os.environ, {'DOT4QQ_WEIXIN_ENABLED': '1', 'DOT4QQ_WEIXIN_ADAPTER_ID': self.binding.adapter_id,
            'DOT4QQ_WEIXIN_BINDING': str(self.file), 'DOT4QQ_WEIXIN_BRIDGE_TOKEN': 'wx-gateway-token-fixture-' * 3,
            'DOT4QQ_WEIXIN_SPOOL': str(self.base / 'spool.sqlite3'), 'DOT4QQ_WEIXIN_PAIRING': '',
            'DOT4QQ_WEIXIN_BACKEND_URL': 'http://mcp:8000'})
        self.env.start(); self.addCleanup(self.env.stop)
        self.bridge = self.mod.Dot4QQWeixinBridge(types.SimpleNamespace())
        self.addAsyncCleanup(self.bridge.terminate)
        self.gateway = self.bridge.owner
        self.gateway.initialize = AsyncMock()
        self.platform = types.SimpleNamespace(meta=lambda: types.SimpleNamespace(name='weixin_oc', id=self.binding.adapter_id),
            token='sensitive-bot-token-fixture', account_id=self.binding.account_id,
            client=types.SimpleNamespace(request_json=AsyncMock(return_value={'ret': 0, 'errcode': 0})))

    def event(self, mid='native-wx-1', *, sender=None, session=None, platform='weixin_oc', private=True,
              binding=None, adapter=None, **extra):
        binding = binding or self.binding
        sender = sender or binding.user_id
        raw = {'message_id': mid, 'message_type': 1, 'from_user_id': sender, 'to_user_id': binding.account_id,
            'context_token': 'sensitive-context-fixture', 'item_list': [{'type': 1, 'text_item': {'text': '微信原文'}}], **extra}
        return types.SimpleNamespace(get_platform_name=lambda: platform, get_self_id=lambda: binding.adapter_id,
            is_private_chat=lambda: private, get_sender_id=lambda: sender, stop_event=unittest.mock.Mock(),
            platform=adapter or self.platform, message_obj=types.SimpleNamespace(raw_message=raw, session_id=session or sender))

    def reply(self, binding=None):
        binding = binding or self.binding
        rid = 'wxreply_' + 'e' * 32
        return {'channel': 'weixin', 'chat_id': binding.chat_id, 'route': binding.route(), 'message_id': 'native-wx-1',
            'reply_id': rid, 'claim_token': 'private-claim-token-fixture', 'client_id': hashlib.sha256(rid.encode()).hexdigest()[:32], 'text': 'Ruby的回复夹具'}

    def backend(self, reply, *, fail_ack=False):
        async def request(action, payload):
            if action == 'incoming':
                self.assertNotIn('context_token', json.dumps(payload)); return {'accepted': True}
            if action == 'claim': return {'reply': reply}
            if action == 'ack' and fail_ack: raise TimeoutError()
            return {'ok': True}
        self.gateway._json = AsyncMock(side_effect=request)

    async def test_shared_config_keeps_qq_events_untouched_and_requires_separate_token(self):
        config = self.base / 'gateway.private.json'
        config.write_text(json.dumps({'bridge_token': 'separate-weixin-token-' * 3}))
        with patch.object(self.mod, 'SHARED_STATE', self.base), patch.dict(os.environ, {}, clear=True):
            gateway = self.mod.Dot4QQWeixinBridge(types.SimpleNamespace())
            self.addAsyncCleanup(gateway.terminate)
            self.assertTrue(gateway.owner.ready)
            self.assertEqual(gateway.owner.endpoint, 'http://weixin-mcp:8000')
            self.assertEqual(Path(gateway.owner.binding_path).parent, self.base / 'binding')
            qq = self.event(platform='aiocqhttp')
            await gateway.on_message(qq)
            qq.stop_event.assert_not_called()
            self.assertFalse(gateway.owner.spool.pending(self.binding.generation))

            with patch.dict(os.environ, {'DOT4QQ_BRIDGE_TOKEN': gateway.owner.token}):
                rejected = self.mod.Dot4QQWeixinBridge(types.SimpleNamespace())
                self.addAsyncCleanup(rejected.terminate)
                self.assertIsNone(rejected.owner.spool)
                weixin = self.event()
                weixin.get_self_id = lambda: 'ruby-weixin'
                await rejected.on_message(weixin)
                weixin.stop_event.assert_called_once()

    async def test_unbound_user_group_QQ_media_missing_native_ID_and_other_session_do_not_trigger(self):
        events = [self.event(sender='stranger'), self.event(private=False), self.event(platform='aiocqhttp'),
            self.event(session='other-session'), self.event(message_id='', msg_id=''),
            self.event(item_list=[{'type': 2, 'text_item': {'text': 'not text'}}]),
            self.event(group_id='room')]
        for event in events: await self.gateway.on_message(event)
        self.assertEqual(self.gateway.spool.pending(self.binding.generation), [])
        self.gateway.initialize.assert_not_awaited()

    async def test_shared_gateway_routes_only_confirmed_family_accounts(self):
        profiles = []
        for i, slot in enumerate(('parent-a', 'parent-b', 'disabled'), 1):
            directory = self.base / 'family' / slot
            (directory / 'binding').mkdir(parents=True)
            (directory / 'gateway.private.json').write_text(json.dumps({'enabled': slot != 'disabled',
                'bridge_token': f'bridge-fixture-{slot}-' * 3}), encoding='utf-8')
            generation = f'{i:032x}'
            binding = Binding(FAMILY_ADAPTER_PREFIX + slot, 'bot-' + slot, 'user-' + slot, 'user-' + slot,
                              generation, None, principal=FAMILY_PRINCIPAL_PREFIX + generation)
            (directory / 'binding/binding.private.json').write_text(json.dumps(binding.document()), encoding='utf-8')
            adapter = types.SimpleNamespace(meta=lambda b=binding: types.SimpleNamespace(name='weixin_oc', id=b.adapter_id),
                token='native-token-fixture', account_id=binding.account_id,
                client=types.SimpleNamespace(request_json=AsyncMock(return_value={})))
            profiles.append((binding, adapter))
        with patch.object(self.mod, 'SHARED_STATE', self.base), patch.object(self.mod, 'require_family_host_isolation'):
            bridge = self.mod.Dot4QQWeixinBridge(types.SimpleNamespace())
        self.addAsyncCleanup(bridge.terminate)

        for binding, adapter in profiles:
            family = bridge.family[binding.adapter_id]
            family.initialize = AsyncMock()
            event = self.event(binding=binding, adapter=adapter)
            await bridge.on_message(event)
            await bridge.on_message(event)
            event.stop_event.assert_called()
            pending = family.spool.pending(binding.generation)
            if not family.active:
                self.assertEqual(pending, [])
                continue
            self.assertEqual(len(pending), 1)
            self.assertEqual(json.loads(pending[0]['payload'])['route'], binding.route())
            cases = (
                self.event(mid='unbound', binding=binding, adapter=adapter, sender=self.binding.user_id),
                self.event(mid='mismatched-session', binding=binding, adapter=adapter, session='fixture-other-session'),
                self.event(mid='group', binding=binding, adapter=adapter, private=False),
                self.event(mid='group-marker', binding=binding, adapter=adapter, group_id='fixture-room'),
                self.event(mid='image', binding=binding, adapter=adapter, item_list=[{'type': 2, 'image_item': {}}]),
            )
            for rejected in cases:
                await bridge.on_message(rejected)
                rejected.stop_event.assert_called_once()
            self.assertEqual(len(family.spool.pending(binding.generation)), 1)

        first, _ = profiles[0]
        other, _ = profiles[1]
        unknown = self.event()
        unknown.get_self_id = lambda: FAMILY_ADAPTER_PREFIX + 'unregistered'
        await bridge.on_message(unknown)
        unknown.stop_event.assert_called_once()
        self.assertEqual(bridge.owner.spool.pending(self.binding.generation), [])

        for binding, adapter in profiles[:2]:
            family = bridge.family[binding.adapter_id]
            foreign = other if binding == first else first
            family._json = AsyncMock(side_effect=[{'accepted': True}, {'reply': self.reply(foreign)}])
            with self.assertRaisesRegex(ValueError, 'weixin_reply_route_rejected'):
                await family.drain_once()
            adapter.client.request_json.assert_not_awaited()
            family._json = AsyncMock(return_value={'reply': self.reply(binding) | {'attachments': []}})
            with self.assertRaisesRegex(ValueError, 'weixin_reply_route_rejected'):
                await family.drain_once()
            adapter.client.request_json.assert_not_awaited()
            family._json = AsyncMock(side_effect=[{'reply': self.reply(binding)}, {'ok': True}])
            await family.drain_once()
            adapter.client.request_json.assert_awaited_once()
            self.assertEqual(adapter.client.request_json.await_args.kwargs['payload']['msg']['to_user_id'], binding.user_id)

    async def test_family_relay_rejects_enable_without_host_isolation(self):
        directory = self.base / 'family/parent-a'
        (directory / 'binding').mkdir(parents=True)
        (directory / 'gateway.private.json').write_text(json.dumps({'enabled': True, 'media_enabled': True,
            'bridge_token': 'fixture-test-bridge-secret-' * 2}), encoding='utf-8')
        generation = '1' * 32
        family_binding = Binding(FAMILY_ADAPTER_PREFIX + 'parent-a', 'fixture-bot', 'fixture-sender', 'fixture-sender',
                                 generation, None, principal=FAMILY_PRINCIPAL_PREFIX + generation)
        (directory / 'binding/binding.private.json').write_text(json.dumps(family_binding.document()), encoding='utf-8')
        with patch.object(self.mod, 'SHARED_STATE', self.base):
            bridge = self.mod.Dot4QQWeixinBridge(types.SimpleNamespace())
        self.addAsyncCleanup(bridge.terminate)
        family = bridge.family[family_binding.adapter_id]
        self.assertFalse(family.active)
        self.assertTrue(bridge.owner.ready)
        family._json = AsyncMock()
        adapter = types.SimpleNamespace(meta=lambda: types.SimpleNamespace(name='weixin_oc', id=family_binding.adapter_id),
                                        token='fixture-adapter-token', account_id=family_binding.account_id)
        event = self.event(binding=family_binding, adapter=adapter)
        await bridge.on_message(event)
        event.stop_event.assert_called_once()
        self.assertEqual(family.spool.pending(generation), [])
        await family.drain_once()
        family._json.assert_not_awaited()

        approval = directory / 'binding/shared-ruby-trial.private.json'
        approval.write_text(json.dumps({'generation': generation, 'enabled': True}), encoding='utf-8')
        with patch.object(self.mod, 'SHARED_STATE', self.base):
            permitted = self.mod.Dot4QQWeixinBridge(types.SimpleNamespace())
        self.addAsyncCleanup(permitted.terminate)
        trial = permitted.family[family_binding.adapter_id]
        trial.initialize = AsyncMock()
        self.assertTrue(trial.active)
        await permitted.on_message(self.event(binding=family_binding, adapter=adapter))
        self.assertEqual(len(trial.spool.pending(generation)), 1)
        approval.unlink()
        await permitted.on_message(self.event(mid='trial-revoked', binding=family_binding, adapter=adapter))
        self.assertEqual(len(trial.spool.pending(generation)), 1)

    async def test_family_photo_and_voice_stay_on_its_adapter_and_image_sends_once(self):
        directory = self.base / 'family/parent-a'
        (directory / 'binding').mkdir(parents=True)
        (directory / 'gateway.private.json').write_text(json.dumps({'enabled': True, 'media_enabled': True,
            'bridge_token': 'fixture-test-bridge-secret-' * 2}), encoding='utf-8')
        generation = 'a' * 32
        binding = Binding(FAMILY_ADAPTER_PREFIX + 'parent-a', 'fixture-bot-a', 'fixture-sender-a', 'fixture-sender-a',
                          generation, None, principal=FAMILY_PRINCIPAL_PREFIX + generation)
        binding_file = directory / 'binding/binding.private.json'
        binding_file.write_text(json.dumps(binding.document()), encoding='utf-8')
        policy = MediaPermissions(frozenset({'image', 'voice', 'file'}), frozenset({'image', 'file'}))
        permission_path(binding_file).write_text(json.dumps(policy.document(generation)), encoding='utf-8')

        with patch.object(self.mod, 'SHARED_STATE', self.base), patch.object(self.mod, 'require_family_host_isolation'):
            bridge = self.mod.Dot4QQWeixinBridge(types.SimpleNamespace())
        self.addAsyncCleanup(bridge.terminate)
        family = bridge.family[binding.adapter_id]
        family.initialize = AsyncMock()
        adapter = types.SimpleNamespace(meta=lambda: types.SimpleNamespace(name='weixin_oc', id=binding.adapter_id),
            token='fixture-adapter-token', account_id=binding.account_id, IMAGE_UPLOAD_TYPE=1, IMAGE_ITEM_TYPE=2,
            client=types.SimpleNamespace(request_json=AsyncMock(return_value={'ret': 0})))
        folder = self.base / 'adapter-temp'
        folder.mkdir()
        raw = png()
        photo = folder / 'weixin_oc_img_fixture.png'
        photo.write_bytes(raw)

        class Image:
            def __init__(self, path):
                self.file = path.as_uri()

        items = [{'type': 2, 'image_item': {}}, {'type': 3, 'voice_item': {'text': '帮我讲这道题'}}]
        event = self.event(binding=binding, adapter=adapter, item_list=items)
        event.message_obj.message = [Image(photo)]
        file_event = self.event(mid='plain-file', binding=binding, adapter=adapter,
                                item_list=[{'type': 4, 'file_item': {}}])
        components = types.SimpleNamespace(Image=Image, File=type('File', (), {}), Record=type('Record', (), {}))
        with (patch.dict(sys.modules, {'fixture_gateway.api.message_components': components}),
              patch.dict(os.environ, {'DOT4QQ_GATEWAY_MEDIA_DIR': str(folder)})):
            await bridge.on_message(file_event)
            await bridge.on_message(event)
            await bridge.on_message(event)
        pending = family.spool.pending(generation)
        self.assertEqual(len(pending), 1)
        body = json.loads(pending[0]['payload'])
        self.assertEqual(body['route'], binding.route())
        self.assertEqual([item['kind'] for item in body['attachments']], ['image', 'voice'])
        self.assertEqual(base64.b64decode(body['attachments'][0]['data']), raw)
        self.assertEqual(base64.b64decode(body['attachments'][1]['data']).decode(), '帮我讲这道题')
        self.assertNotIn('context_token', body)

        filename = '答题说明.png'
        answer = self.reply(binding) | {
            'text': '把 8 个苹果平均分给两个人，每人 4 个。',
            'attachments': [body['attachments'][0] | {'name': filename}],
            'history': [{'user_text': '模拟的主人私聊材料'}],
            'summary': '模拟的另一位家人摘要',
            'tool_result': {'text': '模拟的未整理工具结果'},
            'draft': '模拟的未检查草稿',
        }
        image_item = {'type': 2, 'image_item': {'media': {'encrypt_query_param': 'fixture-image-ref'}}}

        async def upload(user_id, path, upload_type, item_type, name):
            self.assertEqual((user_id, upload_type, item_type), (binding.user_id, 1, 2))
            self.assertEqual(name, filename)
            self.assertEqual(path.read_bytes(), raw)
            return image_item

        adapter._prepare_media_item = AsyncMock(side_effect=upload)
        family._json = AsyncMock(side_effect=[{'accepted': True}, {'reply': answer}, TimeoutError()])
        with self.assertRaises(TimeoutError):
            await family.drain_once()
        family._json = AsyncMock(side_effect=[{'ok': True}, {'reply': None}])
        await family.drain_once()
        adapter._prepare_media_item.assert_awaited_once()
        adapter.client.request_json.assert_awaited_once()
        payload = adapter.client.request_json.await_args.kwargs['payload']
        self.assertEqual(set(payload), {'base_info', 'msg'})
        message = payload['msg']
        self.assertEqual(set(message), {'from_user_id', 'to_user_id', 'client_id', 'message_type', 'message_state',
                                       'context_token', 'item_list'})
        self.assertEqual(message['to_user_id'], binding.user_id)
        self.assertEqual(message['item_list'], [{'type': 1, 'text_item': {'text': answer['text']}}, image_item])
        self.platform.client.request_json.assert_not_awaited()

        family.family_documents_enabled = True
        original = folder / 'weixin_oc_file_fixture.txt'
        original.write_text('本轮附件内容', encoding='utf-8')
        part = components.File()
        part.name, part.file = '原文.txt', original.as_uri()
        file_event.message_obj.message = [part]
        with (patch.dict(sys.modules, {'fixture_gateway.api.message_components': components}),
              patch.dict(os.environ, {'DOT4QQ_GATEWAY_MEDIA_DIR': str(folder)})):
            await bridge.on_message(file_event)
            await bridge.on_message(file_event)
        pending_files = family.spool.pending(generation)
        self.assertEqual(len(pending_files), 1)
        body = json.loads(pending_files[0]['payload'])
        self.assertEqual(body['route'], binding.route())
        self.assertEqual(body['attachments'], [{'kind': 'file', 'name': '原文.txt',
            'data': base64.b64encode(original.read_bytes()).decode()}])

        reply_id = 'wxreply_' + 'd' * 32
        document = {'kind': 'file', 'name': '新笔记.md', 'data': base64.b64encode('本轮整理'.encode()).decode()}
        file_answer = self.reply(binding) | {'reply_id': reply_id, 'message_id': 'plain-file',
            'client_id': hashlib.sha256(reply_id.encode()).hexdigest()[:32], 'attachments': [document]}
        adapter.FILE_UPLOAD_TYPE, adapter.FILE_ITEM_TYPE = 3, 4

        async def upload_document(user_id, path, upload_type, item_type, name):
            self.assertEqual((user_id, upload_type, item_type, name), (binding.user_id, 3, 4, '新笔记.md'))
            self.assertEqual(path.read_text(encoding='utf-8'), '本轮整理')
            return {'type': item_type}

        adapter._prepare_media_item = AsyncMock(side_effect=upload_document)
        adapter.client.request_json.reset_mock()
        family._json = AsyncMock(side_effect=[{'accepted': True}, {'reply': file_answer}, {'ok': True}])
        await family.drain_once()
        adapter._prepare_media_item.assert_awaited_once()
        outgoing = adapter.client.request_json.await_args.kwargs['payload']['msg']
        self.assertEqual(outgoing['to_user_id'], binding.user_id)
        self.assertEqual([item['type'] for item in outgoing['item_list']], [1, 4])

    async def test_duplicate_inbound_goes_to_spool_only_once_and_contains_no_QQ_routing(self):
        event = self.event(); await self.gateway.on_message(event); await self.gateway.on_message(event)
        pending = self.gateway.spool.pending(self.binding.generation)
        self.assertEqual(len(pending), 1)
        payload = json.loads(pending[0]['payload'])
        self.assertEqual(payload['channel'], 'weixin')
        self.assertNotIn('context_token', payload)
        self.assertEqual(payload['route'], self.binding.route())

    async def test_real_send_once_despite_repeated_claims_and_lost_backend_ack(self):
        await self.gateway.on_message(self.event())
        reply = self.reply(); self.backend(reply, fail_ack=True)
        with self.assertRaises(TimeoutError): await self.gateway.drain_once()
        self.platform.client.request_json.assert_awaited_once()
        self.backend(reply)
        await self.gateway.drain_once(); await self.gateway.drain_once()
        self.platform.client.request_json.assert_awaited_once()
        payload = self.platform.client.request_json.await_args.kwargs['payload']
        self.assertEqual(payload['msg']['to_user_id'], self.binding.user_id)
        self.assertEqual(payload['msg']['client_id'], reply['client_id'])
        self.assertEqual(payload['msg']['context_token'], 'sensitive-context-fixture')

    def set_media_permissions(self, receive=(), send=()):
        policy = MediaPermissions(frozenset(receive), frozenset(send))
        permission_path(self.file).write_text(json.dumps(policy.document(self.binding.generation)), encoding='utf-8')

    async def test_native_image_is_read_only_from_official_temp_directory_after_binding(self):
        class Image:
            def __init__(self, path):
                self.file = path.as_uri()

        components = types.SimpleNamespace(Image=Image, File=type('File', (), {}), Record=type('Record', (), {}))
        directory = self.base / 'adapter-temp'
        directory.mkdir()
        photo = directory / 'weixin_oc_img_fixture.png'
        photo.write_bytes(b'test-private-image')
        event = self.event(item_list=[{'type': 2, 'image_item': {}}]); event.message_obj.message = [Image(photo)]
        foreign = self.event(sender='other-user', item_list=[{'type': 2, 'image_item': {}}]); foreign.message_obj.message = [Image(photo)]
        self.set_media_permissions(receive=['image'])
        with (patch.dict(sys.modules, {'fixture_gateway.api.message_components': components}),
              patch.dict(os.environ, {'DOT4QQ_GATEWAY_MEDIA_DIR': str(directory)})):
            await self.gateway.on_message(foreign)
            outside = self.base / photo.name
            outside.write_bytes(b'outside')
            unsafe = self.event(mid='other-message', item_list=[{'type': 2, 'image_item': {}}])
            unsafe.message_obj.message = [Image(outside)]
            await self.gateway.on_message(unsafe)
            await self.gateway.on_message(event)
            pending = self.gateway.spool.pending(self.binding.generation)
            self.assertEqual(len(pending), 1)
            # Read the original blob once from the authorized queue and drop it after forwarding.
            self.assertEqual(json.loads(pending[0]['payload'])['attachments'][0]['data'], base64.b64encode(photo.read_bytes()).decode())
            self.backend(None)
            await self.gateway.drain_once()
            await self.gateway.on_message(event)
            self.assertFalse(self.gateway.spool.pending(self.binding.generation))
            with self.gateway.spool.db() as c:
                self.assertIn('sha256', json.loads(c.execute('SELECT payload FROM wx_spool').fetchone()[0]))

    async def test_native_photo_and_file_share_one_send_and_accept_documented_empty_reply(self):
        self.set_media_permissions(send=['image', 'file'])
        await self.gateway.on_message(self.event())
        photo = {'kind': 'image', 'name': 'steps.png', 'data': base64.b64encode(b'private-photo').decode()}
        document = {'kind': 'file', 'name': 'notes.txt', 'data': base64.b64encode(b'private-note').decode()}
        reply = self.reply() | {'attachments': [photo, document]}
        self.platform.IMAGE_UPLOAD_TYPE = 1; self.platform.IMAGE_ITEM_TYPE = 2
        self.platform.FILE_UPLOAD_TYPE = 3; self.platform.FILE_ITEM_TYPE = 4

        async def upload(user, path, upload_type, item_type, name):
            self.assertEqual(user, self.binding.user_id)
            self.assertIn((upload_type, item_type, name, path.read_bytes()),
                          [(1, 2, 'steps.png', b'private-photo'), (3, 4, 'notes.txt', b'private-note')])
            return {'type': item_type}

        self.platform._prepare_media_item = AsyncMock(side_effect=upload)
        self.platform.client.request_json.return_value = {}
        self.backend(reply, fail_ack=True)
        with self.assertRaises(TimeoutError):
            await self.gateway.drain_once()
        self.backend(reply)
        await self.gateway.drain_once()
        self.platform.client.request_json.assert_awaited_once()
        self.assertEqual(self.platform._prepare_media_item.await_count, 2)
        self.assertEqual([part['type'] for part in self.platform.client.request_json.await_args.kwargs['payload']['msg']['item_list']],
                         [1, 2, 4])
        ack = [request.args[1] for request in self.gateway._json.await_args_list if request.args[0] == 'ack'][0]
        self.assertEqual(ack['outcome'], 'api_accepted')
        with self.gateway.spool.db() as c:
            saved = json.loads(c.execute('SELECT reply_json FROM wx_sends').fetchone()[0])
            self.assertEqual(set(saved), {'reply_id', 'claim_token', 'route'})

    async def test_restart_after_ambiguous_send_does_not_send_again(self):
        await self.gateway.on_message(self.event()); self.gateway.spool.start(self.reply())
        self.backend(None)
        await self.gateway.drain_once()
        self.platform.client.request_json.assert_not_awaited()
        ack = [args.args[1] for args in self.gateway._json.await_args_list if args.args[0] == 'ack'][0]
        self.assertEqual(ack['outcome'], 'needs_review')

    async def test_send_ack_with_message_metadata_and_no_status_codes(self):
        await self.gateway.on_message(self.event())
        self.backend(self.reply())
        self.platform.client.request_json.return_value = {'message_id': 12345}
        await self.gateway.drain_once()
        self.platform.client.request_json.assert_awaited_once()
        ack = next(call.args[1] for call in self.gateway._json.await_args_list if call.args[0] == 'ack')
        self.assertEqual(ack['outcome'], 'api_accepted')
        self.assertEqual(ack['native_message_id'], '12345')

    async def test_nonzero_API_error_and_timeout_never_become_success(self):
        await self.gateway.on_message(self.event()); self.backend(self.reply())
        self.platform.client.request_json.return_value = {'ret': 0, 'errcode': -1}
        await self.gateway.drain_once()
        ack = [args.args[1] for args in self.gateway._json.await_args_list if args.args[0] == 'ack'][0]
        self.assertEqual(ack['outcome'], 'needs_review')

    async def test_wrong_reply_route_does_not_send_to_any_platform(self):
        await self.gateway.on_message(self.event())
        self.backend({**self.reply(), 'channel': 'qq'})
        with self.assertRaises(ValueError): await self.gateway.drain_once()
        self.platform.client.request_json.assert_not_awaited()

    async def test_account_switch_while_claim_in_flight_never_sends_through_new_account(self):
        await self.gateway.on_message(self.event())
        reply = self.reply()
        async def request(action, payload):
            if action == 'incoming': return {'accepted': True}
            if action == 'claim':
                self.platform.account_id = 'different-bot@im.bot'
                self.platform.token = 'different-account-token-fixture'
                return {'reply': reply}
            return {'ok': True}
        self.gateway._json = AsyncMock(side_effect=request)
        await self.gateway.drain_once()
        self.platform.client.request_json.assert_not_awaited()
        ack = [args.args[1] for args in self.gateway._json.await_args_list if args.args[0] == 'ack'][0]
        self.assertEqual(ack['outcome'], 'needs_review')

    async def test_nickname_cannot_override_sender_and_generation_change_prevents_old_queue_send(self):
        event = self.event(sender='different-user'); event.nickname = self.binding.user_id
        await self.gateway.on_message(event)
        self.assertFalse(self.gateway.spool.pending(self.binding.generation))
        await self.gateway.on_message(self.event())
        b = self.binding.document(); b['generation'] = 'f' * 32; self.file.write_text(json.dumps(b))
        self.backend(None); await self.gateway.drain_once()
        self.platform.client.request_json.assert_not_awaited()

    async def test_credential_log_filter_removes_QR_and_API_payloads(self):
        filter_ = self.mod.CredentialLogFilter()
        upstream = logging.LogRecord('fixture_gateway', logging.INFO, '', 0, 'weixin_oc QR credential fixture', (), None)
        self.assertFalse(logging.getLogger('fixture_gateway').filter(upstream))
        for message in ('weixin_oc: QR login https://private/qrcode', 'context_token=sensitive', 'bot_token=sensitive'):
            record = logging.LogRecord('fixture_gateway', logging.INFO, '', 0, message, (), None)
            self.assertFalse(filter_.filter(record))
        self.assertTrue(filter_.filter(logging.LogRecord('fixture_gateway', logging.INFO, '', 0, 'QQ ordinary log', (), None)))
