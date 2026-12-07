"""Exercise real Weixin turns and OAuth without starting a device or a model."""
import copy
import hashlib
import json
import os
import time
from unittest.mock import Mock, patch

from tests.support import AppFixture
from app.service import create_app
from app.weixin import DEVICE_TOOLS
from app.weixin_devices import DEVICES_READ, DEVICE_SCOPES, EXECUTION_SCOPES, TASK_READ
from dot4qq_connect.common import Fault
from dot4qq_core.weixin_binding import Binding
from fastapi.testclient import TestClient


class WeixinDeviceTests(AppFixture):
    def setUp(self):
        super().setUp()
        binding_path = self.base / 'binding.private.json'
        self.binding = Binding('wx-fixture', 'fixture-bot', 'fixture-owner', 'fixture-owner', 'a' * 32, None)
        binding_path.write_text(json.dumps(self.binding.document()), encoding='utf-8')
        self.inventory_path = self.base / 'inventory.json'
        self.grants_path = self.base / 'grants.json'
        self.inventory_path.write_text(json.dumps({
            'version': 1, 'ssh_executable': str(self.base / 'ssh'), 'known_hosts_file': str(self.base / 'known_hosts'),
            'devices': [{'id': 'windows-main', 'display_name': 'ThinkBook 14', 'aliases': ['笔记本'], 'hostname': 'THINKBOOK',
                         'platform': 'windows', 'login_shell': 'powershell', 'interpreter': r'C:\Windows\PowerShell.exe',
                         'disk_paths': ['C:\\'], 'endpoint': {'host': '192.0.2.12', 'port': 22, 'username': 'fixture',
                             'identity_file': str(self.base / 'probe'), 'host_key_alias': 'windows-main'},
                         'tasks': {'identity_file': str(self.base / 'task'), 'workspaces': {'trial': '试用', 'project': '其他工作区'}}}],
        }), encoding='utf-8')
        self.policy = {'version': 1, 'principal_id': self.binding.principal, 'expires_at': None, 'grants': [{
            'chat_id': self.binding.chat_id, 'device_id': 'windows-main', 'task_workspaces': ['trial'],
            'capabilities': ['system.summary', 'tasks.workspaces.list', 'tasks.submit', 'tasks.read', 'tasks.cancel']}]}
        self.write_grants()
        with patch.dict(os.environ, {'DOT4QQ_WEIXIN_ENABLED': '1', 'DOT4QQ_WEIXIN_ONLY': '1',
                'DOT4QQ_WEIXIN_DEVICES_ENABLED': '1', 'DOT4QQ_WEIXIN_BINDING': str(binding_path),
                'DOT4QQ_WEIXIN_SSH_INVENTORY': str(self.inventory_path), 'DOT4QQ_WEIXIN_SSH_GRANTS': str(self.grants_path),
                'DOT4QQ_BRIDGE_ENABLED': '0', 'DOT4QQ_WEIXIN_BRIDGE_TOKEN': 'w' * 40}):
            self.app = create_app(self.cfg)
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)
        self.token = self.grant(' '.join(sorted({'weixin:read', 'weixin:reply'} | DEVICE_SCOPES)))['access_token']
        self.work = self.app.state.weixin.devices
        self.work.transport = Mock()
        self.work.transport.task.side_effect = self.remote_task
        self.operations, self.remote_jobs = [], {}
        self.lost_submit = False

    def write_grants(self):
        self.grants_path.write_text(json.dumps(self.policy), encoding='utf-8')

    def remote_task(self, inventory, device, operation, args):
        self.operations.append((operation, args.copy()))
        if operation == 'tasks.workspaces.list':
            return {'result': {'workspaces': [{'id': 'trial', 'kinds': ['runtime.check', 'codex.new', 'codex.continue']}]}}
        if operation == 'tasks.submit':
            self.remote_jobs[args['job_id']] = {k: v for k, v in args.items() if k != 'instruction'} | {
                'cancel_requested': False, 'native_turn_stopped': False, 'process_exited': False, 'state': 'running',
                'result_text': '', 'content_is_untrusted': True}
            if self.lost_submit:
                raise Fault('ssh_connection_timeout', 504)
        result = self.remote_jobs[args['job_id']]
        if operation == 'tasks.cancel':
            result.update(cancel_requested=True, state='cancel_requested')
        return {'result': copy.deepcopy(result)}

    def call_device(self, tool, values=None, *, token=None):
        return self.call(tool, {'chat_id': self.binding.chat_id, **(values or {})}, token=token or self.token)

    def value(self, tool, values=None, *, token=None):
        response = self.call_device(tool, values, token=token).json()
        self.assertIn('result', response, response)
        return response['result']['structuredContent']

    def turn(self, message_id, body='请让 Codex 在试用目录生成示例。'):
        reply = self.client.post('/weixin/bridge/incoming',
            json={'channel': 'weixin', 'route': self.binding.route(), 'message_id': message_id, 'text': body},
            headers={'Authorization': 'Bearer ' + 'w' * 40})
        self.assertEqual(reply.status_code, 200)
        return self.value('prepare_weixin_turn', {'message_id': message_id, 'request_id': 'prepare-' + message_id})['turn_id']

    def request(self, turn_id):
        return {'device': '笔记本', 'workspace_id': 'trial', 'turn_id': turn_id,
                'request_id': 'start-fixture-1', 'instruction': 'Write a sample text file.', 'timeout_seconds': 120}

    def test_weixin_permissions_and_routes_are_separate_from_QQ_tools(self):
        token = self.grant(f'weixin:read {DEVICES_READ}')['access_token']
        tools = self.rpc('tools/list', token=token).json()['result']['tools']
        self.assertIn('list_weixin_devices', {t['name'] for t in tools})
        self.assertNotIn('start_weixin_codex_task', {t['name'] for t in tools})
        self.assertFalse(any('qq' in t['name'] for t in tools))
        self.assertNotIn('devices.ssh.read', self.client.get('/.well-known/oauth-protected-resource').json()['scopes_supported'])
        result = self.value('get_weixin_permissions', token=token)
        self.assertFalse(result['visitors_enabled'])
        self.assertEqual(result['device_permissions'][0]['display_name'], 'ThinkBook 14')
        self.assertEqual(result['device_permissions'][0]['capabilities'], ['system.summary'])
        r = self.call_device('start_weixin_codex_task', self.request('wrong'), token=token)
        self.assertEqual(r.status_code, 401)
        self.assertFalse(self.operations)
        self.assertIn('error', self.call('list_qq_ssh_devices', {}, token=self.token).json())

    def test_device_probe_and_new_task_workspace_allowlists(self):
        self.work.transport.query.return_value = {'operation': 'system.summary', 'sampled_at': 'fixture-time'}
        probe = self.value('query_weixin_device', {'device': 'ThinkBook 14', 'operation': 'system.summary'})
        self.assertEqual(probe['sample']['sampled_at'], 'fixture-time')
        self.assertEqual(probe['device']['connection_status'], 'connected')
        invalid = self.call_device('query_weixin_device', {'device': '笔记本', 'operation': 'files.text.read'})
        self.assertEqual(invalid.json()['error']['message'], 'weixin_device_operation_denied')
        listing = self.value('list_weixin_task_workspaces', {'device': '笔记本'})
        self.assertEqual(listing['sample']['result']['workspaces'], [{'id': 'trial', 'kinds': ['codex.new']}])
        self.assertEqual(self.operations[-1], ('tasks.workspaces.list', {'workspace_ids': ['trial']}))
        denied = self.call_device('start_weixin_codex_task', self.request(self.turn('wx-1')) | {'workspace_id': 'project'})
        self.assertEqual(denied.json()['error']['message'], 'weixin_device_capability_denied')
        self.assertEqual(len(self.operations), 1)

    def test_disabling_devices_blocks_preexisting_grants_and_keeps_chat(self):
        binding_path = self.base / 'binding.private.json'
        with patch.dict(os.environ, {'DOT4QQ_WEIXIN_ENABLED': '1', 'DOT4QQ_WEIXIN_ONLY': '1',
                'DOT4QQ_WEIXIN_BINDING': str(binding_path), 'DOT4QQ_WEIXIN_BRIDGE_TOKEN': 'w' * 40,
                'DOT4QQ_WEIXIN_DEVICES_ENABLED': '0', 'DOT4QQ_WEIXIN_MEDIA_ENABLED': '1',
                'DOT4QQ_BRIDGE_ENABLED': '0'}):
            self.client = TestClient(create_app(self.cfg))
        self.addCleanup(self.client.close)

        metadata = self.client.get('/.well-known/oauth-protected-resource').json()
        self.assertTrue(DEVICE_SCOPES.isdisjoint(metadata['scopes_supported']))
        instructions = self.rpc('server/discover', token=self.token).json()['result']['instructions']
        self.assertIn('send a new request in QQ', instructions)
        catalogue = self.rpc('tools/list', token=self.token).json()['result']['tools']
        self.assertTrue(DEVICE_TOOLS.keys().isdisjoint(t['name'] for t in catalogue))
        self.assertEqual(self.value('get_weixin_permissions')['device_permissions'], [])
        for tool in DEVICE_TOOLS:
            with self.subTest(tool=tool):
                self.assertEqual(self.call_device(tool).json()['error']['message'], 'weixin_devices_disabled')

        turn_id = self.turn('wx-qq-computer-only')
        reply = self.value('commit_weixin_turn', {'turn_id': turn_id, 'request_id': 'reply-qq-computer-only',
                                                'text': '请在 QQ 发起电脑请求。'})
        self.assertEqual(reply['state'], 'queued')
        self.assertFalse(self.operations)

    def test_uncertain_submit_is_saved_and_only_observed_with_stable_request_id(self):
        self.lost_submit = True
        request = self.request(self.turn('wx-1'))
        first = self.value('start_weixin_codex_task', request)
        self.assertEqual(first['state'], 'needs_review')
        self.assertEqual(first['error_code'], 'ssh_connection_timeout')
        replay = self.value('start_weixin_codex_task', request)
        self.assertTrue(replay['replayed'])
        self.assertEqual(first['id'], replay['id'])
        changed_request = self.call_device('start_weixin_codex_task', request | {'request_id': 'new-incorrect-id'})
        self.assertEqual(changed_request.json()['error']['message'], 'weixin_task_duplicate_source')
        self.force_check()
        self.work.poll_once()
        self.assertEqual(self.operations[-1], ('tasks.read', {'job_id': first['id']}))
        current = self.value('get_weixin_codex_task', {'job_id': first['id']})
        self.assertEqual(current['state'], 'running')
        self.assertEqual([op for op, _ in self.operations].count('tasks.submit'), 1)

    def force_check(self):
        with self.app.state.db.connect() as c:
            c.execute('UPDATE wx_codex_tasks SET next_check=0')

    def test_lease_stops_renewing_when_original_execution_grant_is_revoked(self):
        execution_token = self.grant(' '.join(sorted(EXECUTION_SCOPES)))['access_token']
        job = self.value('start_weixin_codex_task', self.request(self.turn('wx-1')), token=execution_token)
        self.force_check()
        self.work.poll_once()
        self.assertIn('lease_until', self.operations[-1][1])
        self.assertLessEqual(self.operations[-1][1]['lease_until'], job['deadline'])
        with self.app.state.db.connect() as c:
            c.execute('DELETE FROM oauth_access WHERE digest=?', (hashlib.sha256(execution_token.encode()).hexdigest(),))
        self.force_check()
        self.work.poll_once()
        self.assertEqual(self.operations[-1], ('tasks.read', {'job_id': job['id']}))
        self.policy['grants'] = []
        self.write_grants()
        before = len(self.operations)
        self.assertIn('error', self.call_device('get_weixin_codex_task', {'job_id': job['id']}).json())
        self.force_check()
        self.work.poll_once()
        self.assertEqual(len(self.operations), before)

    def test_foreign_sources_and_job_ids_are_denied_and_cancel_does_not_assert_exit(self):
        self.assertIn('error', self.call_device('start_weixin_codex_task', self.request('qq-turn-fixture')).json())
        self.assertEqual(self.operations, [])
        turn_id = self.turn('wx-1')
        job = self.value('start_weixin_codex_task', self.request(turn_id))
        read_token = self.grant(f'weixin:read {TASK_READ}')['access_token']
        self.assertEqual(self.call_device('get_weixin_codex_task', {'job_id': 'sshtask_' + 'b' * 32},
                                        token=read_token).json()['error']['message'], 'weixin_task_not_found')
        self.value('commit_weixin_turn', {'turn_id': turn_id, 'request_id': 'queued-1', 'text': '示例任务已开始。'})
        self.assertIn('error', self.call_device('cancel_weixin_codex_task', {'job_id': job['id'], 'turn_id': turn_id}).json())
        other = self.turn('wx-2', '取消前面的示例任务。')
        result = self.value('cancel_weixin_codex_task', {'job_id': job['id'], 'turn_id': other})
        self.assertEqual(result['state'], 'cancel_requested')
        self.assertFalse(result['task']['native_turn_stopped'])
        self.assertFalse(result['task']['process_exited'])
        self.assertFalse(result['automatic_weixin_completion_reply'])
        with self.app.state.db.connect() as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM q4_ssh_tasks').fetchone()[0], 0)
            self.assertEqual(c.execute('SELECT COUNT(*) FROM outgoing').fetchone()[0], 0)
