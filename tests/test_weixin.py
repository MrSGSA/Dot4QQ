"""Real SQLite/FastAPI/OAuth tests; no Weixin, QQ, host or model network calls."""
import asyncio
import base64
import hashlib
import io
import json
import os
import time
import wave
from unittest.mock import patch
from tests.support import AppFixture
from tests.result_samples import office
from dot4qq_core.weixin_binding import Binding
from app.service import create_app
from app.weixin import EVENT
from fastapi.testclient import TestClient
from PIL import Image
from dot4qq_core.weixin_permissions import MEDIA_READ, MEDIA_REPLY, MediaPermissions, permission_path


class Webhook:
    def __init__(self): self.events = []
    async def post(self, url, secret, sid, event_id, payload):
        if payload.get('type') == 'verification':
            return 200, json.dumps({'challenge': payload['challenge']}).encode()
        self.events.append(payload)
        return 200, b'{}'


class WeixinTests(AppFixture):
    def setUp(self):
        super().setUp()
        self.binding_path = self.base / 'binding.private.json'
        self.binding = Binding('wx-test', 'test-bot@im.bot', 'test-owner@im.wechat',
            'test-owner@im.wechat', 'a' * 32, int(time.time()) + 3600)
        self.binding_path.write_text(json.dumps(self.binding.document()))
        self.wxenv = patch.dict(os.environ, {'DOT4QQ_WEIXIN_ENABLED': '1',
            'DOT4QQ_WEIXIN_BINDING': str(self.binding_path), 'DOT4QQ_WEIXIN_BRIDGE_TOKEN': 'w' * 40})
        self.wxenv.start(); self.addCleanup(self.wxenv.stop)
        self.sender = Webhook(); self.write_policy()
        self.app = create_app(self.cfg, sender=self.sender)
        self.client = TestClient(self.app); self.addCleanup(self.client.close)
        self.wx_token = self.grant('weixin:read weixin:reply')['access_token']

    def post(self, action, payload, *, token='w' * 40):
        return self.client.post('/weixin/bridge/' + action, json=payload, headers={'Authorization': 'Bearer ' + token})

    def incoming(self, mid='wx-native-1', text='微信测试', **extra):
        return self.post('incoming', {'channel': 'weixin', 'route': self.binding.route(),
            'message_id': mid, 'text': text, **extra})

    def prepare(self, mid='wx-native-1', request='wx-event-task-1', token=None):
        return self.call('prepare_weixin_turn', {'chat_id': self.binding.chat_id,
            'message_id': mid, 'request_id': request}, token=token or self.wx_token).json()['result']['structuredContent']

    def queue(self, mid='wx-native-1', answer='微信回复'):
        self.incoming(mid)
        turn = self.prepare(mid, request='prepare-' + mid)
        args = {'chat_id': self.binding.chat_id, 'turn_id': turn['turn_id'],
                'request_id': 'commit-' + mid, 'text': answer}
        response = self.call('commit_weixin_turn', args, token=self.wx_token)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()['result']['structuredContent'], args

    def subscribe(self):
        return self.rpc('events/subscribe', {'name': EVENT, 'arguments': {'chat_id': self.binding.chat_id},
            'delivery': {'mode': 'webhook', 'url': 'https://callback.example.test/events',
                         'secret': 'whsec_' + base64.b64encode(b's' * 32).decode()}}, token=self.wx_token)

    def set_media_policy(self, receive=(), send=()):
        data = MediaPermissions(frozenset(receive), frozenset(send)).document(self.binding.generation)
        permission_path(self.binding_path).write_text(json.dumps(data), encoding='utf-8')

    def enable_media(self):
        self.client.close()
        with patch.dict(os.environ, {'DOT4QQ_WEIXIN_ONLY': '1', 'DOT4QQ_BRIDGE_ENABLED': '0', 'DOT4QQ_WEIXIN_MEDIA_ENABLED': '1'}):
            self.app = create_app(self.cfg, sender=self.sender)
        self.client = TestClient(self.app); self.addCleanup(self.client.close)
        self.assertEqual(set(self.client.get('/.well-known/oauth-protected-resource').json()['scopes_supported']),
                         {'weixin:read', 'weixin:reply', MEDIA_READ, MEDIA_REPLY})
        return self.grant(f'weixin:read weixin:reply {MEDIA_READ} {MEDIA_REPLY}')['access_token']

    @staticmethod
    def image_fixture():
        image = io.BytesIO()
        Image.new('RGB', (2, 2), 'red').save(image, format='PNG')
        return image.getvalue()

    @staticmethod
    def media_item(kind, filename, raw):
        return {'kind': kind, 'name': filename, 'data': base64.b64encode(raw).decode()}

    def test_media_only_ingress_deduplicates_and_uses_live_owner_scope(self):
        token = self.enable_media()
        image = self.image_fixture()
        attach = self.media_item('image', 'photo.png', image)
        denied = self.incoming(text='', attachments=[attach])
        self.assertEqual(denied.status_code, 403)
        self.set_media_policy(receive=['image'])
        wrong = self.binding.route() | {'user_id': 'other-owner'}
        denied = self.post('incoming', {'channel': 'weixin', 'route': wrong, 'message_id': 'foreign', 'text': '',
                                        'attachments': [attach]})
        self.assertEqual(denied.status_code, 403)
        self.assertTrue(self.incoming(text='', attachments=[attach]).json()['created'])
        self.assertFalse(self.incoming(text='', attachments=[attach]).json()['created'])
        text_only = self.prepare()
        self.assertEqual(text_only['attachment_authorization_required'], MEDIA_READ)
        self.assertNotIn('attachments', text_only)
        turn = self.prepare(token=token)
        self.assertEqual(turn['text'], '')
        self.assertEqual(len(turn['attachments']), 1)
        args = {'chat_id': self.binding.chat_id, 'turn_id': turn['turn_id'],
                'attachment_id': turn['attachments'][0]['attachment_id']}
        self.assertEqual(self.call('read_weixin_attachment', args, token=self.wx_token).status_code, 401)
        preview = self.call('read_weixin_attachment', args, token=token).json()['result']
        self.assertEqual(preview['content'][1], {'type': 'image', 'mimeType': 'image/png', 'data': attach['data']})
        self.assertNotIn('data', preview['structuredContent'])
        self.set_media_policy()
        self.assertIn('error', self.call('read_weixin_attachment', args, token=token).json())
        self.assertNotIn('attachments', self.prepare(token=token))

    def test_voice_transcript_and_wav_share_the_owner_voice_permission(self):
        token = self.enable_media()
        self.set_media_policy(receive=['file', 'voice'])
        audio = io.BytesIO()
        with wave.open(audio, 'wb') as writer:
            writer.setparams((1, 2, 8000, 0, 'NONE', 'not compressed'))
            writer.writeframes(b'\0' * 400)
        attachments = [self.media_item('voice', 'voice-transcript.txt', '语音正文'.encode()),
                       self.media_item('voice', 'voice.wav', audio.getvalue())]
        self.assertEqual(self.incoming(text='', attachments=attachments).status_code, 200)
        turn = self.prepare(token=token)
        args = {'chat_id': self.binding.chat_id, 'turn_id': turn['turn_id']}
        transcript = self.call('read_weixin_attachment', args | {'attachment_id': turn['attachments'][0]['attachment_id']}, token=token).json()['result']
        self.assertEqual(transcript['structuredContent']['text'], '语音正文')
        wav = self.call('read_weixin_attachment', args | {'attachment_id': turn['attachments'][1]['attachment_id']}, token=token).json()['result']
        self.assertEqual(wav['content'][1], {'type': 'audio', 'mimeType': 'audio/wav', 'data': attachments[1]['data']})

    def test_office_input_previews_and_revoked_reply_authorization_blocks_whole_send(self):
        token = self.enable_media()
        self.set_media_policy(receive=['file'], send=['file'])
        slides = office('.pptx', extras={'ppt/slides/slide1.xml':
            '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
            '<a:p><a:r><a:t>Presentation preview</a:t></a:r></a:p></p:sld>'})
        docs = [self.media_item('file', 'document.docx', office('.docx')),
                self.media_item('file', 'slides.pptx', slides)]
        self.assertEqual(self.incoming(attachments=docs).status_code, 200)
        turn = self.prepare(token=token)
        for attachment, expected in zip(turn['attachments'], ['Dot4QQ synthetic result', 'Presentation preview']):
            result = self.call('read_weixin_attachment', {'chat_id': self.binding.chat_id, 'turn_id': turn['turn_id'],
                'attachment_id': attachment['attachment_id']}, token=token).json()['result']['structuredContent']
            self.assertEqual(result['text'], expected)
            self.assertIsNone(result['next_offset'])
        args = {'chat_id': self.binding.chat_id, 'turn_id': turn['turn_id']}
        weixin = self.app.state.weixin
        with patch.object(weixin.media.downloader, 'fetch', return_value=slides):
            imported = self.call('import_weixin_reply_file', args | {'request_id': 'import-office', 'filename': 'slides.pptx',
                'file': {'file_id': 'office-input', 'download_url': 'https://files.oaiusercontent.com/example'}},
                token=token).json()['result']['structuredContent']
        queued = self.call('commit_weixin_turn', args | {'request_id': 'office-reply', 'text': '文件已准备。',
            'attachment_ids': [imported['attachment_id']]}, token=token).json()['result']['structuredContent']
        with self.app.state.db.connect() as c:
            c.execute('DELETE FROM oauth_access WHERE digest=?', (hashlib.sha256(token.encode()).hexdigest(),))
        self.assertIsNone(self.post('claim', {}).json()['reply'])
        receipt = self.call('get_weixin_turn_status', {'chat_id': self.binding.chat_id, 'message_id': turn['message_id']},
                            token=self.wx_token).json()['result']['structuredContent']
        self.assertEqual(receipt['reply_id'], queued['reply_id'])
        self.assertEqual(receipt['state'], 'blocked')
        self.assertFalse(receipt['send_api_accepted'])

    def test_reply_attachment_staging_is_idempotent_and_scoped_to_turn(self):
        token = self.enable_media()
        self.set_media_policy(send=['image', 'file'])
        self.incoming(); first = self.prepare(token=token)
        self.incoming(mid='other'); second = self.prepare(mid='other', token=token)
        image = self.image_fixture()
        reference = {'file_id': 'host-file-1', 'download_url': 'https://files.oaiusercontent.com/signed'}
        args = {'chat_id': self.binding.chat_id, 'turn_id': first['turn_id'], 'request_id': 'media-import-1',
                'filename': 'answer.png', 'file': reference}
        with patch.object(self.app.state.weixin.media.downloader, 'fetch', return_value=image) as fetch:
            self.assertEqual(self.call('import_weixin_reply_file', args, token=self.wx_token).status_code, 401)
            self.assertEqual(fetch.call_count, 0)
            saved = self.call('import_weixin_reply_file', args, token=token).json()['result']['structuredContent']
            replay = self.call('import_weixin_reply_file', args, token=token).json()['result']['structuredContent']
            self.assertEqual(replay['attachment_id'], saved['attachment_id']); self.assertTrue(replay['replayed'])
            self.assertEqual(fetch.call_count, 1)
        commit = {'chat_id': self.binding.chat_id, 'turn_id': first['turn_id'], 'request_id': 'media-commit',
                  'text': '', 'attachment_ids': [saved['attachment_id']]}
        self.assertIn('error', self.call('commit_weixin_turn', commit | {'turn_id': second['turn_id']}, token=token).json())
        self.assertEqual(self.call('commit_weixin_turn', commit, token=self.wx_token).status_code, 401)
        queued = self.call('commit_weixin_turn', commit, token=token).json()['result']['structuredContent']
        self.assertEqual(self.call('commit_weixin_turn', commit, token=token).json()['result']['structuredContent'], queued)
        native = self.post('claim', {}).json()['reply']
        self.assertEqual(native['attachments'], [self.media_item('image', 'answer.png', image)])
        self.assertIsNone(self.post('claim', {}).json()['reply'])
        ack = self.post('ack', {'reply_id': native['reply_id'], 'claim_token': native['claim_token'], 'outcome': 'needs_review'})
        self.assertEqual(ack.status_code, 200)
        with self.app.state.db.connect() as c:
            self.assertIsNone(c.execute('SELECT data FROM wx_media WHERE reply_id=?', (native['reply_id'],)).fetchone()[0])
        self.assertIsNone(self.post('claim', {}).json()['reply'])

    def test_disabled_has_no_routes_scopes_events_tools_or_tables(self):
        with patch.dict(os.environ, {'DOT4QQ_WEIXIN_ENABLED': '0'}):
            app = create_app(self.cfg)
        with TestClient(app) as client:
            self.assertEqual(client.post('/weixin/bridge/claim', json={}).status_code, 404)
            self.assertNotIn('weixin:read', client.get('/.well-known/oauth-protected-resource').json()['scopes_supported'])
        # The enabled fixture already created tables; use a fresh DB to check disabled initialization.
        from dataclasses import replace
        with patch.dict(os.environ, {'DOT4QQ_WEIXIN_ENABLED': '0'}):
            fresh = create_app(replace(self.cfg, db_path=str(self.base / 'disabled.sqlite3')))
        with fresh.state.db.connect() as c:
            self.assertIsNone(c.execute("SELECT name FROM sqlite_master WHERE name LIKE 'wx_%'").fetchone())

    def test_unbound_wrong_user_session_bot_generation_channel_and_group_fields_rejected(self):
        for field in ('user_id', 'session_id', 'account_id', 'adapter_id', 'generation'):
            route = {**self.binding.route(), field: 'another-identity'}
            self.assertEqual(self.incoming(route=route).status_code, 403)
        self.assertEqual(self.incoming(channel='qq').status_code, 403)
        self.assertEqual(self.incoming(group_id='a-group').status_code, 403)
        with self.app.state.db.connect() as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM wx_incoming').fetchone()[0], 0)

    def test_deduplicated_incoming_and_immutable_single_reply(self):
        self.assertTrue(self.incoming().json()['created'])
        self.assertFalse(self.incoming().json()['created'])
        self.assertEqual(self.incoming(text='changed text').status_code, 403)
        first = self.prepare(); again = self.prepare()
        self.assertEqual(first, again)
        args = {'chat_id': self.binding.chat_id, 'turn_id': first['turn_id'], 'request_id': 'commit-once', 'text': '唯一回复'}
        one = self.call('commit_weixin_turn', args, token=self.wx_token).json()['result']['structuredContent']
        two = self.call('commit_weixin_turn', args, token=self.wx_token).json()['result']['structuredContent']
        self.assertEqual(one, two)
        changed = self.call('commit_weixin_turn', {**args, 'text': '第二条'}, token=self.wx_token).json()
        self.assertIn('error', changed)
        with self.app.state.db.connect() as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM wx_replies').fetchone()[0], 1)

    def test_weixin_reply_cannot_be_claimed_by_QQ_and_QQ_still_works(self):
        wx_reply, _ = self.queue()
        self.assertIsNone(self.client.post('/bridge/claim', headers=self.bridge_auth(), json={'wait_seconds': 0}).json()['reply'])
        self.client.post('/bridge/incoming', headers=self.bridge_auth(), json={'message_id': 'qq-native', 'text': 'QQ原文'})
        qq_token = self.grant('qq:read qq:reply')['access_token']
        queued = self.call('send_qq_reply', {'chat_id': 'qq-private-12345', 'message_id': 'qq-native', 'text': 'QQ回复'}, token=qq_token).json()['result']['structuredContent']
        qq_claim = self.client.post('/bridge/claim', headers=self.bridge_auth(), json={'wait_seconds': 0}).json()['reply']
        self.assertEqual(qq_claim['reply_id'], queued['reply_id'])
        self.assertNotEqual(qq_claim['reply_id'], wx_reply['reply_id'])
        wx_claim = self.post('claim', {}).json()['reply']
        self.assertEqual(wx_claim['reply_id'], wx_reply['reply_id'])
        self.assertEqual(wx_claim['channel'], 'weixin')

    def test_QQ_only_tokens_do_not_grant_Weixin_and_Weixin_only_cannot_read_QQ(self):
        qq = self.grant('qq:read qq:reply')['access_token']
        self.assertEqual(self.call('prepare_weixin_turn', {'chat_id': self.binding.chat_id,
            'message_id': 'wx', 'request_id': 'event'}, token=qq).status_code, 401)
        self.assertEqual(self.call('get_chat_history', {'chat_id': 'qq-private-12345'}, token=self.wx_token).status_code, 401)
        self.assertEqual(self.post('claim', {}, token='b' * 40).status_code, 401)
        self.assertEqual(self.client.post('/bridge/claim', json={'wait_seconds': 0},
            headers={'Authorization': 'Bearer ' + 'w' * 40}).status_code, 401)

    def test_Weixin_history_never_contains_QQ_text(self):
        self.client.post('/bridge/incoming', headers=self.bridge_auth(), json={'message_id': 'qq-history', 'text': 'QQ-only secret fixture'})
        self.incoming()
        data = self.prepare()
        self.assertNotIn('QQ-only secret fixture', json.dumps(data))
        self.assertFalse(data['task_execution']['inherited_QQ_permissions'])
        self.assertEqual(data['task_execution']['device_SSH_file_permissions'], [])

    def test_queued_API_success_and_device_confirmation_are_distinct(self):
        receipt, _ = self.queue()
        self.assertEqual(receipt['state'], 'queued')
        self.assertFalse(receipt['send_api_accepted']); self.assertFalse(receipt['received_on_device'])
        claim = self.post('claim', {}).json()['reply']
        self.assertIsNone(self.post('claim', {}).json()['reply'])  # no reclaim or resend after uncertainty
        ack = {'reply_id': claim['reply_id'], 'claim_token': claim['claim_token'], 'outcome': 'api_accepted'}
        self.assertEqual(self.post('ack', {**ack, 'received_on_device': True}).status_code, 403)
        accepted = self.post('ack', ack).json()
        self.assertTrue(accepted['send_api_accepted']); self.assertFalse(accepted['received_on_device'])
        self.assertEqual(accepted, self.post('ack', ack).json())
        confirmed = self.client.post('/weixin/admin/received', json={'reply_id': claim['reply_id'], 'confirmation_id': 'actual-owner-confirmation-fixture'},
            headers={'Authorization': 'Bearer ' + self.cfg.admin_token})
        self.assertTrue(confirmed.json()['received_on_device'])

    def test_expired_binding_stops_incoming_commit_and_claim(self):
        self.incoming(); turn = self.prepare()
        b = self.binding.document(); b['expires_at'] = 1
        self.binding_path.write_text(json.dumps(b))
        self.assertEqual(self.incoming('next').status_code, 403)
        self.assertEqual(self.post('claim', {}).status_code, 403)
        self.assertIn('error', self.call('commit_weixin_turn', {'chat_id': self.binding.chat_id,
            'turn_id': turn['turn_id'], 'request_id': 'expire-commit', 'text': 'should not queue'}, token=self.wx_token).json())

    def test_scoped_event_deduplication_and_revocation(self):
        response = self.subscribe()
        self.assertIn('result', response.json(), response.text)
        self.incoming(); self.incoming()
        asyncio.run(self.app.state.deliver_once())
        self.assertEqual(len(self.sender.events), 1)
        event = self.sender.events[0]
        self.assertEqual(event['name'], EVENT)
        self.assertEqual(event['data']['channel'], 'weixin')
        self.assertNotIn('context_token', json.dumps(event))
        # Expiring the actual OAuth grant blocks a pending event before its webhook is sent.
        self.incoming('wx-second')
        with self.app.state.db.connect() as c:
            c.execute('UPDATE oauth_access SET expires_at=0')
        asyncio.run(self.app.state.deliver_once())
        self.assertEqual(len(self.sender.events), 1)

    def test_events_filters_cannot_cross_channels_or_alter_QQ_subscriptions(self):
        self.assertIn('result', self.subscribe().json())
        result = self.rpc('events/subscribe', {'name': EVENT, 'arguments': {'chat_id': 'qq-private-12345'},
            'delivery': {'mode': 'webhook', 'url': 'https://callback.example.test/e', 'secret': 'unused'}}, token=self.wx_token)
        self.assertIn('error', result.json())
        with self.app.state.db.connect() as c:
            names = [row[0] for row in c.execute('SELECT name FROM subscriptions')]
        self.assertEqual(names, [EVENT])

    def test_private_context_credentials_are_rejected_at_server_boundary(self):
        self.assertEqual(self.incoming(context_token='credential-fixture').status_code, 403)
        self.assertEqual(self.incoming(token='credential-fixture').status_code, 403)

    def test_other_OAuth_principal_and_new_generation_cannot_take_old_turn(self):
        self.incoming(); turn = self.prepare()
        with self.assertRaises(ValueError):
            self.app.state.weixin.call('get_weixin_turn_status', {'chat_id': self.binding.chat_id,
                'message_id': 'wx-native-1'}, 'oauth:someone-else', {'weixin:read'})
        value = self.binding.document(); value['generation'] = 'c' * 32
        self.binding_path.write_text(json.dumps(value))
        self.assertIn('error', self.call('commit_weixin_turn', {'chat_id': self.binding.chat_id,
            'turn_id': turn['turn_id'], 'request_id': 'old-generation', 'text': 'old reply'}, token=self.wx_token).json())

    def test_isolated_weixin_connection_advertises_only_Weixin_scopes_and_tools(self):
        with patch.dict(os.environ, {'DOT4QQ_WEIXIN_ONLY': '1', 'DOT4QQ_BRIDGE_ENABLED': '0'}):
            self.app = create_app(self.cfg)
        self.client.close(); self.client = TestClient(self.app); self.addCleanup(self.client.close)
        self.assertEqual(set(self.client.get('/.well-known/oauth-protected-resource').json()['scopes_supported']),
                         {'weixin:read', 'weixin:reply'})
        tokens = self.grant('weixin:read weixin:reply')
        tools = self.rpc('tools/list', token=tokens['access_token']).json()['result']['tools']
        self.assertEqual({t['name'] for t in tools}, {'prepare_weixin_turn', 'commit_weixin_turn', 'get_weixin_turn_status', 'get_pending_weixin_messages'})
        events = self.rpc('events/list', token=tokens['access_token']).json()['result']['events']
        self.assertEqual([e['name'] for e in events], [EVENT])
        event = events[0]
        self.assertEqual(event['delivery'], ['webhook'])
        self.assertEqual(event['inputSchema']['required'], ['chat_id'])
        self.assertEqual(set(event['payloadSchema']['required']), {'channel', 'chat_id', 'message_id'})
        self.assertEqual(event['payloadSchema']['properties']['channel']['enum'], ['weixin'])
        self.assertIn('error', self.call('send_qq_reply', {'chat_id': 'qq-private-12345', 'message_id': 'any', 'text': 'must not send'}, token=tokens['access_token']).json())
        self.assertEqual(self.client.post('/ingest/mock', json={'text': 'not QQ'},
            headers={'Authorization': 'Bearer ' + self.cfg.ingest_token}).status_code, 404)

    def test_Weixin_only_mode_refuses_enabled_QQ_bridge(self):
        with patch.dict(os.environ, {'DOT4QQ_WEIXIN_ONLY': '1'}):
            with self.assertRaisesRegex(RuntimeError, 'cannot_enable_QQ'):
                create_app(self.cfg)

    def test_expired_event_delivery_can_recover_after_real_new_grant_and_resubscribe(self):
        self.subscribe(); self.incoming()
        with self.app.state.db.connect() as c:
            c.execute('UPDATE oauth_access SET expires_at=0')
        asyncio.run(self.app.state.deliver_once())
        self.assertEqual(len(self.sender.events), 0)
        self.wx_token = self.grant('weixin:read weixin:reply')['access_token']
        self.subscribe()
        asyncio.run(self.app.state.deliver_once())
        self.assertEqual(len(self.sender.events), 1)

    def test_parallel_duplicate_commits_create_only_one_reply(self):
        from concurrent.futures import ThreadPoolExecutor
        self.incoming(); turn = self.prepare()
        args = {'chat_id': self.binding.chat_id, 'turn_id': turn['turn_id'], 'request_id': 'parallel-commit', 'text': 'one reply'}
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda _: self.app.state.weixin.call('commit_weixin_turn', args, 'oauth:owner', {'weixin:read','weixin:reply'}), range(4)))
        self.assertEqual(len({r['reply_id'] for r in results}), 1)

    def test_missing_host_event_payload_recovers_only_Weixin_pending(self):
        self.client.post('/bridge/incoming', headers=self.bridge_auth(), json={'message_id': 'qq-private-only', 'text': 'QQ private content'})
        self.incoming('wx-recovery')
        data = self.call('get_pending_weixin_messages', {'chat_id': self.binding.chat_id}, token=self.wx_token).json()['result']['structuredContent']
        self.assertEqual([row['message_id'] for row in data['messages']], ['wx-recovery'])
        self.assertNotIn('QQ private content', json.dumps(data))
        self.queue('wx-recovery')
        data = self.call('get_pending_weixin_messages', {'chat_id': self.binding.chat_id}, token=self.wx_token).json()['result']['structuredContent']
        self.assertEqual(data['messages'], [])

    def test_owner_confirmation_after_uncertain_send_does_not_invent_API_success(self):
        receipt, _ = self.queue()
        claim = self.post('claim', {}).json()['reply']
        self.post('ack', {'reply_id': claim['reply_id'], 'claim_token': claim['claim_token'], 'outcome': 'needs_review'})
        confirmed = self.client.post('/weixin/admin/received', json={'reply_id': receipt['reply_id'],
            'confirmation_id': 'owner-confirmed-despite-lost-API-response'},
            headers={'Authorization': 'Bearer ' + self.cfg.admin_token})
        self.assertEqual(confirmed.status_code, 200)
        self.assertTrue(confirmed.json()['received_on_device'])
        self.assertFalse(confirmed.json()['send_api_accepted'])
        self.assertIsNone(confirmed.json()['api_accepted_at'])
