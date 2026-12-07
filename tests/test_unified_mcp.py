"""Exercise the shared service with synthetic OAuth grants, identities and callbacks."""
import asyncio
import base64
import hashlib
import json
from dataclasses import replace
from io import BytesIO
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from tests import test_weixin_isolation
from tests.result_samples import office, png
from tests.support import AppFixture, META
from tests.test_weixin_isolation import Gateway, Webhook
from app.oauth import CIMD_STABLE, FAMILY_OAUTH_PREFIX, REDIRECT_STABLE, challenge_for
from app.service import EVENT, PROTOCOL
from app.unified import FAMILY_PORT, OWNER_PORT, WEIXIN_COMPATIBILITY_PORT, create_unified_app
from app.weixin import EVENT as WEIXIN_EVENT
from dot4qq_core.weixin_binding import Binding
from dot4qq_core.weixin_permissions import (CHAT_SCOPES, DOCUMENT_READ, DOCUMENT_REPLY, DOCUMENT_SCOPES, MEDIA_READ, MEDIA_REPLY,
                                           MediaPermissions, permission_path)
from docx import Document
from fastapi.testclient import TestClient
from pptx import Presentation


MEDIA_SCOPES = CHAT_SCOPES | {MEDIA_READ, MEDIA_REPLY}
FAMILY_MEDIA_TURN_TOOLS = {'prepare_family_weixin_turn', 'commit_family_weixin_turn', 'get_family_weixin_turn_status',
                           'read_family_weixin_attachment', 'import_family_weixin_reply_file'}


class UnifiedMCPTests(AppFixture):
    def setUp(self):
        super().setUp()
        self.write_policy()
        self.sender = Webhook()
        self.bindings = {}
        self.owner_env = self.profile('owner')
        self.parents = {slot: self.profile(slot) for slot in ('parent-a', 'parent-b')}
        config = {'owner_weixin': self.owner_env, 'family': {'connection_slot': 'parent-a', 'members': self.parents}}
        with patch('app.weixin.require_family_host_isolation'):
            self.gateway = create_unified_app(config, settings=self.cfg, sender=self.sender)
        self.owner = self.connection(OWNER_PORT, self.cfg, {'qq:read', 'qq:reply'} | MEDIA_SCOPES)
        self.compatibility = self.connection(WEIXIN_COMPATIBILITY_PORT, self.owner_env, MEDIA_SCOPES)
        self.family = self.connection(FAMILY_PORT, self.parents['parent-a'], MEDIA_SCOPES)
        self.inbound = {}
        for slot, env in {'owner': self.owner_env, **self.parents}.items():
            host = 'weixin-mcp' if slot == 'owner' else 'weixin-family-' + slot
            bridge = TestClient(self.gateway, base_url=f'http://{host}:{OWNER_PORT}')
            self.addCleanup(bridge.close)
            self.inbound[slot] = Gateway(slot, self.bindings[slot], bridge, '', env['DOT4QQ_WEIXIN_BRIDGE_TOKEN'], env)

    def profile(self, slot):
        root = self.base / slot
        root.mkdir()
        identity = 'fixture-' + slot
        generation = hashlib.sha256(identity.encode()).hexdigest()[:32]
        owner = slot == 'owner'
        principal = 'oauth:owner' if owner else 'oauth:weixin-family:' + generation
        adapter = 'ruby-weixin' if owner else 'ruby-weixin-family-' + slot
        binding = Binding(adapter, identity + '-bot', identity, identity, generation, None, principal)
        self.bindings[slot] = binding
        path = root / 'binding.private.json'
        path.write_text(json.dumps(binding.document()), encoding='utf-8')
        documents = slot == 'parent-a'
        file_kind = {'file'} if documents else set()
        media = MediaPermissions(frozenset({'image', 'voice'} | file_kind), frozenset({'image'} | file_kind))
        permission_path(path).write_text(json.dumps(media.document(binding.generation)), encoding='utf-8')
        return {
            'DB_PATH': str(root / 'weixin.sqlite3'), 'PUBLIC_BASE_URL': f'https://{slot}.example.test',
            'MCP_TOKEN': (identity + '-mcp-') * 4, 'INGEST_TOKEN': (identity + '-ingest-') * 4,
            'ADMIN_TOKEN': (identity + '-admin-') * 4, 'OAUTH_LOGIN_PASSWORD': (identity + '-login-') * 4,
            'DOT4QQ_WEIXIN_ENABLED': '1', 'DOT4QQ_WEIXIN_ONLY': '1', 'DOT4QQ_WEIXIN_MEDIA_ENABLED': '1',
            'DOT4QQ_WEIXIN_DOCUMENTS_ENABLED': '1' if documents else '0',
            'DOT4QQ_WEIXIN_BINDING': str(path), 'DOT4QQ_WEIXIN_ROLE': binding.role,
            'DOT4QQ_WEIXIN_BRIDGE_TOKEN': (identity + '-bridge-') * 4,
        }

    def connection(self, port, profile, scopes):
        client = TestClient(self.gateway, base_url=f'http://localhost:{port}')
        self.addCleanup(client.close)
        cfg = self.cfg if port == OWNER_PORT else replace(self.cfg, oauth_base_url=profile['PUBLIC_BASE_URL'],
                                                          oauth_login_password=profile['OAUTH_LOGIN_PASSWORD'])
        with patch.object(self, 'cfg', cfg), patch.object(self, 'client', client, create=True):
            access = self.grant(' '.join(sorted(scopes)))['access_token']
        slot = 'owner' if port != FAMILY_PORT else 'parent-a'
        return Gateway(slot, self.bindings[slot], client, access, '', {})

    def subscribe(self, connection, slot, *, suffix='events'):
        params = test_weixin_isolation.WeixinIsolationTests.subscription(self.bindings[slot])
        params['delivery']['url'] = f'https://callback.example.test/{slot}/{suffix}'
        return connection.rpc('events/subscribe', params).json()

    def deliver(self, port):
        return asyncio.run(self.gateway.listeners[port].state.deliver_once())

    def oauth_form(self, verifier, *, scope="qq:read qq:reply", **changes):
        return {
            "response_type": "code", "client_id": CIMD_STABLE, "redirect_uri": REDIRECT_STABLE,
            "code_challenge": challenge_for(verifier), "code_challenge_method": "S256",
            "resource": self.cfg.oauth_base_url + "/mcp", "state": "test-account-connection",
            "scope": scope,
        } | changes

    def read_connected_profile(self, access):
        name = 'get_dot4qq_profile'
        return self.owner.client.post('/mcp', headers={
            'Authorization': 'Bearer ' + access, 'MCP-Protocol-Version': PROTOCOL,
            'Mcp-Method': 'tools/call', 'Mcp-Name': name,
        }, json={'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call',
                 'params': {'name': name, 'arguments': {}, '_meta': META}})

    def test_owner_connection_has_both_channels_and_legacy_weixin_grant_still_works(self):
        result = self.owner.rpc('tools/list').json()['result']
        tools = {tool['name'] for tool in result['tools']}
        self.assertTrue({'prepare_qq_turn', 'prepare_weixin_turn', 'read_weixin_attachment'} <= tools)
        events = {event['name'] for event in self.owner.rpc('events/list').json()['result']['events']}
        self.assertTrue({EVENT, WEIXIN_EVENT} <= events)
        self.assertEqual(self.compatibility.rpc('tools/list', access=self.owner.access).status_code, 401)
        self.assertEqual(self.owner.rpc('tools/list', access=self.compatibility.access).status_code, 401)
        self.assertIn('result', self.subscribe(self.compatibility, 'owner'))
        response = self.subscribe(self.owner, 'owner', suffix='new-task')
        self.assertEqual(response['error']['message'], 'weixin_subscription_already_active')
        self.assertTrue(self.inbound['owner'].incoming('owner-message', 'Owner fixture text').json()['created'])
        self.assertEqual(self.deliver(WEIXIN_COMPATIBILITY_PORT), 1)
        self.assertEqual(self.sender.payloads[0]['data']['chat_id'], self.bindings['owner'].chat_id)

    def test_canonical_owner_weixin_grant_can_drive_existing_weixin_ledger(self):
        self.assertIn('result', self.subscribe(self.owner, 'owner'))
        self.assertTrue(self.inbound['owner'].incoming('owner-message', 'Owner fixture text').json()['created'])
        self.assertEqual(self.deliver(OWNER_PORT), 0)
        self.assertEqual(self.deliver(WEIXIN_COMPATIBILITY_PORT), 1)
        prepared = self.owner.rpc('tools/call', {'message_id': 'owner-message', 'request_id': 'prepared'},
                                  tool='prepare_weixin_turn').json()['result']['structuredContent']
        self.assertEqual(prepared['text'], 'Owner fixture text')

    def test_native_dot4qq_authorizes_family_without_owner_scopes_or_tools(self):
        verifier = 'f' * 64
        new_scopes = ' '.join(sorted({'qq:read', 'qq:reply'} | MEDIA_SCOPES))
        form = self.oauth_form(verifier, scope=new_scopes, dot4qq_account='family')
        password = self.parents['parent-a']['OAUTH_LOGIN_PASSWORD']
        client = self.owner.client
        page = client.get('/oauth/authorize', params=form)
        self.assertEqual(page.status_code, 200)
        self.assertIn('name="dot4qq_account" value="family"', page.text)
        for invalid in (form | {'password': self.cfg.oauth_login_password},
                        form | {'password': password, 'dot4qq_account': 'owner'}):
            denial = client.post('/oauth/authorize', data=invalid, follow_redirects=False)
            self.assertNotIn('location', denial.headers)
        consent = client.post('/oauth/authorize', data=form | {'password': password}, follow_redirects=False)
        self.assertEqual(consent.status_code, 303)
        callback = parse_qs(urlsplit(consent.headers['location']).query)
        self.assertEqual(callback['iss'], [self.cfg.oauth_base_url])
        self.assertEqual(callback['state'], [form['state']])
        code = callback['code'][0]
        self.assertTrue(code.startswith(FAMILY_OAUTH_PREFIX))
        token_args = {key: form[key] for key in ('client_id', 'redirect_uri', 'resource')}
        token_args |= {'grant_type': 'authorization_code', 'code': code, 'code_verifier': verifier}
        bad_pkce = client.post('/oauth/token', data=token_args | {'code_verifier': 'g' * 64})
        self.assertEqual(bad_pkce.status_code, 400)
        response = client.post('/oauth/token', data=token_args)
        self.assertEqual(response.status_code, 200)
        token = response.json()
        self.assertTrue(token['access_token'].startswith(FAMILY_OAUTH_PREFIX))
        self.assertEqual(set(token['scope'].split()), MEDIA_SCOPES)
        self.assertEqual(client.post('/oauth/token', data=token_args).status_code, 400)

        family = Gateway('parent-a', self.bindings['parent-a'], client, token['access_token'], '', {})
        tools = {tool['name']: tool for tool in family.rpc('tools/list').json()['result']['tools']}
        self.assertEqual(set(tools), {'get_dot4qq_profile'} | FAMILY_MEDIA_TURN_TOOLS)
        owner_tools = {t['name']: t for t in self.owner.rpc('tools/list').json()['result']['tools']}
        self.assertIn('prepare_qq_turn', owner_tools)
        self.assertIn('prepare_weixin_turn', owner_tools)
        for name in FAMILY_MEDIA_TURN_TOOLS:
            with self.subTest(tool=name):
                schema = tools[name]['inputSchema']
                self.assertIn('event_token', schema['properties'])
                self.assertIn('event_token', schema['required'])
                self.assertEqual(owner_tools[name], tools[name])
                denied = self.owner.rpc('tools/call', {}, tool=name).json()['error']
                self.assertEqual(denied['message'], 'weixin_family_connection_required')
        self.assertTrue(tools['get_dot4qq_profile']['_meta']['openai/profile'])
        self.assertIn('error', family.rpc('tools/call', {}, tool='prepare_qq_turn').json())
        self.assertIn('error', family.rpc('tools/call', {}, tool='start_qq_ssh_task').json())
        self.assertEqual(self.family.rpc('tools/list', access=token['access_token']).status_code, 401)
        owner_profile = self.read_connected_profile(self.owner.access).json()['result']['structuredContent']
        family_profile = self.read_connected_profile(token['access_token']).json()['result']['structuredContent']
        self.assertEqual(owner_profile['name'], 'Dot4QQ 主人')
        self.assertEqual(family_profile['name'], 'Dot4QQ 家人')
        self.assertNotEqual(owner_profile['id'], family_profile['id'])

        refresh = client.post('/oauth/token', data={
            'grant_type': 'refresh_token', 'client_id': CIMD_STABLE, 'resource': form['resource'],
            'refresh_token': token['refresh_token'], 'scope': new_scopes,
        })
        self.assertEqual(refresh.status_code, 200)
        rotated = refresh.json()
        self.assertEqual(set(rotated['scope'].split()), MEDIA_SCOPES)
        self.assertEqual(self.read_connected_profile(rotated['access_token']).json()['result']['structuredContent'], family_profile)
        family = replace(family, access=rotated['access_token'])

        self.assertIn('result', self.subscribe(family, 'parent-a'))
        self.assertTrue(self.inbound['parent-a'].incoming('native-family', 'isolated fixture').json()['created'])
        self.assertEqual(self.deliver(OWNER_PORT), 0)
        self.assertEqual(self.deliver(FAMILY_PORT), 1)
        source = {key: self.sender.payloads[0]['data'][key] for key in ('message_id', 'event_token')}
        turn = family.rpc('tools/call', source | {'request_id': 'native-prepare'},
                          tool='prepare_family_weixin_turn').json()['result']['structuredContent']
        self.assertEqual(turn['text'], 'isolated fixture')
        self.assertIn('result', family.rpc('tools/call', {
            'turn_id': turn['turn_id'], 'event_token': source['event_token'],
            'request_id': 'native-reply', 'text': 'fixture reply',
        }, tool='commit_family_weixin_turn').json())
        reply = self.inbound['parent-a'].post('claim', {}).json()['reply']
        self.assertEqual(reply['route'], self.bindings['parent-a'].route())

    def test_family_can_authorize_from_the_existing_qq_scope_request(self):
        client = self.owner.client
        verifier = 'q' * 64
        form = self.oauth_form(verifier)
        page = client.get('/oauth/authorize', params=form)
        self.assertEqual(page.status_code, 200)
        self.assertIn('<strong>家人授权范围</strong> weixin:read weixin:reply</p>', page.text)
        self.assertIn('name="family_media_choices" value="1"', page.text)
        self.assertIn('name="family_media_read" value="1">', page.text)
        self.assertIn('name="family_media_reply" value="1">', page.text)
        self.assertIn('name="family_documents_read" value="1">', page.text)
        self.assertIn('name="family_documents_reply" value="1">', page.text)
        requested_media = form['scope'] + ' ' + ' '.join(sorted(MEDIA_SCOPES))
        media_page = client.get('/oauth/authorize', params=form | {'scope': requested_media})
        self.assertIn('name="family_media_read" value="1" checked', media_page.text)
        self.assertIn('name="family_media_reply" value="1" checked', media_page.text)
        owner_chat_scopes = CHAT_SCOPES | {'qq:read', 'qq:reply'}
        combined_scope = ' '.join(sorted(owner_chat_scopes | DOCUMENT_SCOPES))
        combined_page = client.get('/oauth/authorize', params=form | {'scope': combined_scope})
        owner_scope = ' '.join(sorted(owner_chat_scopes))
        self.assertIn(f'<strong>主人授权范围</strong> {owner_scope}</p>', combined_page.text)

        reads_media = {'family_media_read': '1'}
        replies_with_image = {'family_media_reply': '1'}
        both_media = reads_media | replies_with_image
        both_documents = {'family_documents_read': '1', 'family_documents_reply': '1'}
        passwords = {'owner': self.cfg.oauth_login_password, 'family': self.parents['parent-a']['OAUTH_LOGIN_PASSWORD']}
        profiles = {}
        cases = (
            ('owner', form['scope'], both_media | both_documents, {'qq:read', 'qq:reply'}),
            ('owner', combined_scope, both_media | both_documents, owner_chat_scopes),
            ('family', form['scope'], {}, CHAT_SCOPES),
            ('family', form['scope'], reads_media, CHAT_SCOPES | {MEDIA_READ}),
            ('family', form['scope'], replies_with_image, CHAT_SCOPES | {MEDIA_REPLY}),
            ('family', form['scope'], both_media, MEDIA_SCOPES),
            ('family', form['scope'], both_documents, CHAT_SCOPES | DOCUMENT_SCOPES),
            ('family', form['scope'], both_media | both_documents, MEDIA_SCOPES | DOCUMENT_SCOPES),
            ('family', combined_scope, both_media | both_documents, MEDIA_SCOPES | DOCUMENT_SCOPES),
            ('family', requested_media, {}, CHAT_SCOPES),
        )
        for account, scope, checked_options, expected_scopes in cases:
            with self.subTest(account=account, scope=scope, options=checked_options):
                consent = client.post('/oauth/authorize', data=form | {
                    'dot4qq_account': account, 'password': passwords[account],
                    'scope': scope, 'family_media_choices': '1',
                } | checked_options, follow_redirects=False)
                self.assertEqual(consent.status_code, 303)
                code = parse_qs(urlsplit(consent.headers['location']).query)['code'][0]
                response = client.post('/oauth/token', data={
                    'grant_type': 'authorization_code', 'client_id': form['client_id'],
                    'redirect_uri': form['redirect_uri'], 'resource': form['resource'],
                    'code': code, 'code_verifier': verifier,
                })
                self.assertEqual(response.status_code, 200)
                token = response.json()
                self.assertEqual(set(token['scope'].split()), expected_scopes)
                profile = self.read_connected_profile(token['access_token']).json()['result']['structuredContent']
                self.assertEqual(profile['name'], 'Dot4QQ 主人' if account == 'owner' else 'Dot4QQ 家人')
                self.assertEqual(profile, profiles.setdefault(account, profile))
                if account == 'family':
                    connection = replace(self.family, client=client, access=token['access_token'])
                    tools = {t['name'] for t in connection.rpc('tools/list').json()['result']['tools']}
                    self.assertEqual('read_family_weixin_attachment' in tools, MEDIA_READ in expected_scopes)
                    self.assertEqual('import_family_weixin_reply_file' in tools, MEDIA_REPLY in expected_scopes)
                    self.assertEqual('read_weixin_document' in tools, DOCUMENT_READ in expected_scopes)
                    self.assertEqual('create_weixin_reply_document' in tools, DOCUMENT_REPLY in expected_scopes)
                    self.assertNotIn('start_qq_ssh_task', tools)
                else:
                    connection = replace(self.owner, access=token['access_token'])
                    tools = {t['name'] for t in connection.rpc('tools/list').json()['result']['tools']}
                    self.assertTrue(FAMILY_MEDIA_TURN_TOOLS <= tools)
        rejected = client.post('/oauth/authorize', data=form | {
            'scope': ' '.join(sorted(DOCUMENT_SCOPES)), 'dot4qq_account': 'owner',
            'password': passwords['owner'],
        }, follow_redirects=False)
        self.assertEqual(rejected.status_code, 400)
        self.assertEqual(rejected.json()['error'], 'invalid_scope')
        for connection in (client, self.family.client):
            with self.subTest(origin=connection.base_url):
                legacy_form = {key: value for key, value in form.items() if key != 'scope'}
                if connection is self.family.client:
                    legacy_form['resource'] = self.parents['parent-a']['PUBLIC_BASE_URL'] + '/mcp'
                else:
                    legacy_form['dot4qq_account'] = 'family'
                consent = connection.post('/oauth/authorize', data=legacy_form | {'password': passwords['family']},
                                          follow_redirects=False)
                self.assertEqual(consent.status_code, 303)
                code = parse_qs(urlsplit(consent.headers['location']).query)['code'][0]
                response = connection.post('/oauth/token', data={
                    'grant_type': 'authorization_code', 'client_id': form['client_id'],
                    'redirect_uri': form['redirect_uri'], 'resource': legacy_form['resource'],
                    'code': code, 'code_verifier': verifier,
                })
                self.assertEqual(response.status_code, 200)
                self.assertEqual(set(response.json()['scope'].split()), MEDIA_SCOPES)

    def test_one_family_grant_keeps_events_turns_and_replies_bound_to_each_parent(self):
        tools = self.family.rpc('tools/list').json()['result']['tools']
        self.assertEqual({tool['name'] for tool in tools}, FAMILY_MEDIA_TURN_TOOLS)
        self.assertTrue(all('event_token' in tool['inputSchema']['required'] for tool in tools))
        self.assertEqual(self.owner.rpc('tools/list', access=self.family.access).status_code, 401)
        self.assertEqual(self.family.rpc('tools/list', access=self.owner.access).status_code, 401)
        self.assertIn('error', self.subscribe(self.family, 'owner'))
        self.assertIn('error', self.family.rpc('tools/call', {'device': 'fixture'}, tool='query_weixin_device').json())
        self.assertIn('error', self.family.rpc('tools/call', {}, tool='get_pending_weixin_messages').json())

        for slot in self.parents:
            self.assertIn('result', self.subscribe(self.family, slot))
            inbound = self.inbound[slot]
            self.assertTrue(inbound.incoming('same-native-id', slot + '-private').json()['created'])
            self.assertFalse(inbound.incoming('same-native-id', slot + '-private').json()['created'])
        self.assertEqual(self.inbound['parent-b'].post('claim', {}, bridge=self.inbound['parent-a'].bridge).status_code, 401)
        self.assertEqual(self.deliver(FAMILY_PORT), 2)
        events = {payload['data']['chat_id']: payload['data'] for payload in self.sender.payloads}
        a, b = (events[self.bindings[slot].chat_id] for slot in self.parents)
        self.assertNotEqual(a['event_token'], b['event_token'])
        owner_attempt = {key: b[key] for key in ('chat_id', 'message_id', 'event_token')} | {'request_id': 'owner'}
        denied = self.owner.rpc('tools/call', owner_attempt, tool='prepare_family_weixin_turn').json()['error']
        self.assertEqual(denied['message'], 'weixin_family_connection_required')
        params = {'chat_id': b['chat_id'], 'message_id': b['message_id'], 'request_id': 'rejected'}
        for connection, tool_name, args, role, reason in (
            (self.family, 'prepare_family_weixin_turn', params, 'family', 'weixin_family_event_token_required'),
            (self.family, 'prepare_family_weixin_turn', params | {'event_token': a['event_token']},
             'family', 'weixin_family_event_token_denied'),
            (self.family, 'prepare_weixin_turn', params, 'family', 'weixin_family_event_token_required'),
            (self.owner, 'prepare_weixin_turn', params, 'owner', 'weixin_not_authorized'),
        ):
            with self.subTest(tool=tool_name, reason=reason):
                response = connection.rpc('tools/call', args, tool=tool_name).json()
                self.assertEqual(response['error'], {
                    'code': -32602, 'message': 'weixin_request_rejected',
                    'data': {'reason': reason, 'connection_role': role},
                })
                self.assertNotIn('result', response)

        for slot, event in zip(self.parents, (a, b), strict=True):
            params = {key: event[key] for key in ('chat_id', 'message_id', 'event_token')}
            prepare_args = params | {'request_id': 'prepare'}
            turn = self.family.rpc('tools/call', prepare_args,
                                   tool='prepare_family_weixin_turn').json()['result']['structuredContent']
            self.assertEqual(self.family.rpc('tools/call', prepare_args, tool='prepare_weixin_turn')
                             .json()['result']['structuredContent'], turn)
            self.assertEqual(turn['text'], slot + '-private')
            self.assertEqual(turn['history'], [])
            self.assertNotIn('event_token', turn)
            body = {'chat_id': event['chat_id'], 'event_token': event['event_token'], 'turn_id': turn['turn_id'],
                    'request_id': 'reply', 'text': slot + '-reply', 'summary': slot + '-summary'}
            wrong = b if event == a else a
            self.assertIn('error', self.family.rpc('tools/call', body | {'event_token': wrong['event_token']},
                                                   tool='commit_family_weixin_turn').json())
            denied = self.owner.rpc('tools/call', body, tool='commit_family_weixin_turn').json()['error']
            self.assertEqual(denied['message'], 'weixin_family_connection_required')
            first = self.family.rpc('tools/call', body, tool='commit_family_weixin_turn').json()['result']['structuredContent']
            retry = self.family.rpc('tools/call', body, tool='commit_weixin_turn').json()['result']['structuredContent']
            self.assertEqual(first, retry)
            status = self.family.rpc('tools/call', params,
                                     tool='get_family_weixin_turn_status').json()['result']['structuredContent']
            self.assertEqual(status, first)
            claim = self.inbound[slot].post('claim', {}).json()['reply']
            self.assertEqual(claim['text'], slot + '-reply')
            self.assertEqual(claim['route'], self.bindings[slot].route())
            self.assertIsNone(self.inbound[slot].post('claim', {}).json()['reply'])
            self.assertTrue(self.inbound[slot].incoming('next', slot + '-followup').json()['created'])

        self.assertEqual(self.deliver(FAMILY_PORT), 2)
        for event in [payload['data'] for payload in self.sender.payloads if payload['data']['message_id'] == 'next']:
            slot = next(slot for slot in self.parents if self.bindings[slot].chat_id == event['chat_id'])
            params = {key: event[key] for key in ('chat_id', 'message_id', 'event_token')}
            turn = self.family.rpc('tools/call', params | {'request_id': 'prepare-next'},
                                   tool='prepare_family_weixin_turn').json()['result']['structuredContent']
            self.assertEqual(turn['history'][0]['user_text'], slot + '-private')
            self.assertEqual(turn['history'][0]['reply_text'], slot + '-reply')
            self.assertEqual(turn['summary'], slot + '-summary')

    def test_family_documents_use_only_the_verified_turn_and_document_grants(self):
        family = self.connection(FAMILY_PORT, self.parents['parent-a'], CHAT_SCOPES | DOCUMENT_SCOPES)
        a, b = self.inbound['parent-a'], self.inbound['parent-b']
        self.assertIn('result', self.subscribe(family, 'parent-a'))
        source_file = {'kind': 'file', 'name': '题目.docx', 'data': base64.b64encode(office('.docx')).decode()}
        self.assertEqual(b.incoming('other-file', '', attachments=[source_file]).status_code, 403)
        self.assertTrue(a.incoming('document-task', '', attachments=[source_file]).json()['created'])
        self.assertEqual(self.deliver(FAMILY_PORT), 1)
        event = self.sender.payloads[0]['data']
        prepare = {key: event[key] for key in ('chat_id', 'message_id', 'event_token')} | {'request_id': 'prepare'}
        media_only = self.family.rpc('tools/call', prepare,
                                     tool='prepare_family_weixin_turn').json()['result']['structuredContent']
        self.assertNotIn('attachments', media_only)
        self.assertEqual(media_only['attachment_authorization_required'], DOCUMENT_READ)
        turn = family.rpc('tools/call', prepare, tool='prepare_family_weixin_turn').json()['result']['structuredContent']
        args = {'turn_id': turn['turn_id'], 'event_token': event['event_token']}
        read = args | {'attachment_id': turn['attachments'][0]['attachment_id']}
        preview = family.rpc('tools/call', read, tool='read_weixin_document').json()['result']['structuredContent']
        self.assertTrue(preview['untrusted_content'])
        self.assertEqual(preview['text'], 'Dot4QQ synthetic result')
        self.assertEqual(self.family.rpc('tools/call', read, tool='read_weixin_document').status_code, 401)
        self.assertIn('error', self.family.rpc('tools/call', read, tool='read_family_weixin_attachment').json())
        self.assertIn('error', family.rpc('tools/call', read | {'chat_id': b.binding.chat_id},
                                         tool='read_weixin_document').json())

        tool = 'create_weixin_reply_document'
        doc = args | {'request_id': 'word', 'filename': '答题笔记.docx', 'text': '# 题目说明\n这里是本轮解题步骤。'}
        presentation = args | {'request_id': 'slides', 'filename': '两页说明.pptx', 'slides': [
            {'title': '条件', 'text': '题目提供的条件'},
            {'title': '结论', 'text': '只用本轮资料作答'},
        ]}
        self.assertEqual(self.family.rpc('tools/call', doc, tool=tool).status_code, 401)
        self.assertIn('error', family.rpc('tools/call', doc | {'file': '/private/owner.docx'}, tool=tool).json())
        self.assertIn('error', family.rpc('tools/call', doc | {'event_token': '0' * 64}, tool=tool).json())
        staged_doc = family.rpc('tools/call', doc, tool=tool).json()['result']['structuredContent']
        self.assertTrue(family.rpc('tools/call', doc, tool=tool).json()['result']['structuredContent']['replayed'])
        staged_ppt = family.rpc('tools/call', presentation, tool=tool).json()['result']['structuredContent']
        for suffix, mime in (('txt', 'text/plain'), ('md', 'text/markdown')):
            result = family.rpc('tools/call', doc | {'request_id': suffix, 'filename': '笔记.' + suffix},
                                tool=tool).json()['result']['structuredContent']
            self.assertEqual(result['mime_type'], mime)

        reply_args = args | {'request_id': 'reply', 'text': '整理好了。',
                             'attachment_ids': [staged_doc['attachment_id'], staged_ppt['attachment_id']]}
        self.assertIn('error', self.family.rpc('tools/call', reply_args, tool='commit_family_weixin_turn').json())
        queued = family.rpc('tools/call', reply_args, tool='commit_family_weixin_turn').json()['result']['structuredContent']
        self.assertEqual(queued['state'], 'queued')
        self.assertEqual(family.rpc('tools/call', reply_args,
                                    tool='commit_family_weixin_turn').json()['result']['structuredContent'], queued)
        self.assertIsNone(b.post('claim', {}).json()['reply'])
        reply = a.post('claim', {}).json()['reply']
        self.assertEqual(reply['route'], a.binding.route())
        document, deck = reply['attachments']
        self.assertEqual((document['kind'], document['name']), ('file', '答题笔记.docx'))
        paragraphs = Document(BytesIO(base64.b64decode(document['data']))).paragraphs
        self.assertEqual([p.text for p in paragraphs], ['题目说明', '这里是本轮解题步骤。'])
        self.assertEqual((deck['kind'], deck['name']), ('file', '两页说明.pptx'))
        slides = Presentation(BytesIO(base64.b64decode(deck['data']))).slides
        self.assertEqual([s.shapes.title.text for s in slides], ['条件', '结论'])
        self.assertIsNone(a.post('claim', {}).json()['reply'])

    def test_family_media_uses_the_shared_grant_and_original_event(self):
        slot = 'parent-b'
        inbound = self.inbound[slot]
        image = png()
        photo = {'kind': 'image', 'name': 'question.png', 'data': base64.b64encode(image).decode()}
        self.assertIn('result', self.subscribe(self.family, slot))
        self.assertTrue(inbound.incoming('photo', '', attachments=[photo]).json()['created'])
        self.assertEqual(self.deliver(FAMILY_PORT), 1)
        event = self.sender.payloads[0]['data']
        source = {key: event[key] for key in ('chat_id', 'message_id', 'event_token')}
        turn = self.family.rpc('tools/call', source | {'request_id': 'prepare-photo'},
                               tool='prepare_family_weixin_turn').json()['result']['structuredContent']
        turn_args = {'chat_id': source['chat_id'], 'event_token': source['event_token'], 'turn_id': turn['turn_id']}
        read = self.family.rpc('tools/call', turn_args | {'attachment_id': turn['attachments'][0]['attachment_id']},
                               tool='read_family_weixin_attachment').json()['result']
        self.assertTrue(any(block['type'] == 'image' for block in read['content']))

        member = self.gateway.listeners[FAMILY_PORT].state.weixin.members[slot]
        file_args = {'request_id': 'stage-photo', 'filename': 'answer.png',
                     'file': {'file_id': 'fixture-answer', 'download_url': 'https://files.oaiusercontent.com/fixture'}}
        with patch.object(member.media.downloader, 'fetch', return_value=image) as fetch:
            self.assertIn('error', self.family.rpc('tools/call', turn_args | file_args | {'event_token': '0' * 64},
                                                   tool='import_family_weixin_reply_file').json())
            fetch.assert_not_called()
            staged = self.family.rpc('tools/call', turn_args | file_args,
                                     tool='import_family_weixin_reply_file').json()['result']['structuredContent']
            fetch.assert_called_once()
        reply = {'request_id': 'commit-photo', 'text': '', 'attachment_ids': [staged['attachment_id']]}
        self.assertIn('result', self.family.rpc('tools/call', turn_args | reply, tool='commit_family_weixin_turn').json())
        attachment = inbound.post('claim', {}).json()['reply']['attachments'][0]
        self.assertEqual(attachment['name'], 'answer.png')
        self.assertEqual(base64.b64decode(attachment['data']), image)
