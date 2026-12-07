"""Isolated settings and real local OAuth grants; never use deployment env files."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'integration' / 'production'))

from fastapi.testclient import TestClient
from app.service import Settings, create_app
from app.oauth import CIMD_STABLE, REDIRECT_STABLE

META = {'io.modelcontextprotocol/protocolVersion': '2026-07-28',
        'io.modelcontextprotocol/clientCapabilities': {},
        'io.modelcontextprotocol/clientInfo': {'name': 'local-regression', 'version': '1'}}


class AppFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.policy_path = self.base / 'policy.json'
        self.policy = dict(principal_id='oauth:owner', scopes=[], allowed_nodes=['node-alpha'],
                           allowed_chats=['qq-private-12345'], expires_at=int(time.time()) + 3600)
        self.env = patch.dict(os.environ, {
            'DOT4QQ_CONNECT_ENABLED': '0', 'DOT4QQ_ARTIFACTS_ENABLED': '0',
            'DOT4QQ_CONNECT_FILES_ENABLED': '0',
            'DOT4QQ_TEXT_OUTPUT_ENABLED': '0',
            'DOT4QQ_RESULT_OUTPUT_ENABLED': '0',
            'DOT4QQ_RESULT_OPENAI_REGIONAL_HOSTS': '0',
            'DOT4QQ_TYPING_ENABLED': '0',
            'DOT4QQ_TURN_MESSAGES_ENABLED': '0', 'DOT4QQ_MULTI_OUTPUT_ENABLED': '0',
            'DOT4QQ_CODEX_ENABLED': '0',
            'DOT4QQ_SSH_DEVICES_ENABLED': '0',
            'DOT4QQ_SSH_CONTENT_ENABLED': '0',
            'DOT4QQ_SSH_TASKS_ENABLED': '0',
            'DOT4QQ_SSH_TASK_RESULTS_ENABLED': '0', 'DOT4QQ_SSH_TASK_COMPLETION_ENABLED': '0',
            'DOT4QQ_COMPUTER_WORK_ENABLED': '0', 'DOT4QQ_COMPUTER_READ_ENABLED': '0',
            'DOT4QQ_TASK_CONTINUATION_ENABLED': '0', 'DOT4QQ_PROJECT_WORK_ENABLED': '0',
            'DOT4QQ_HISTORY_FORK_ENABLED': '0',
            'DOT4QQ_JOURNAL_WRITING_ENABLED': '0','DOT4QQ_JOURNAL_AT':'23:50',
            'DOT4QQ_CHAT_IO_THREADS_ENABLED': '0','DOT4QQ_TOOL_TIMINGS_ENABLED':'0',
            'DOT4QQ_FIXED_COMMANDS_ENABLED': '0', 'DOT4QQ_ACTIVITY_JOURNAL_ENABLED': '0',
            'DOT4QQ_FEATURE_POLICY': str(self.policy_path),
            'DOT4QQ_BRIDGE_ENABLED': '1', 'DOT4QQ_BRIDGE_TOKEN': 'b' * 40,
            'DOT4QQ_QQ_CHAT_ID': 'qq-private-12345', 'DOT4QQ_QQ_OWNER_ID': '12345',
            'DOT4QQ_MEDIA_DIR': str(self.base / 'media'),
            'DOT4QQ_ARTIFACT_DB': str(self.base / 'artifacts.sqlite3'),
            'DOT4QQ_ARTIFACT_BINDING_ID': 'test-bot-67890',
            'DOT4QQ_ARTIFACT_BINDING_GENERATION': '1',
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.cfg = Settings(db_path=str(self.base / 'chat.sqlite3'),
            mcp_token='m' * 40, ingest_token='i' * 40, admin_token='a' * 40,
            chat_ids=frozenset({'demo-chat', 'qq-private-12345'}),
            sender_ids=frozenset({'demo-user', '12345'}),
            oauth_base_url='https://example.test', oauth_login_password='test-password-' * 4)

    def write_policy(self):
        self.policy_path.write_text(json.dumps(self.policy), encoding='utf-8')

    def build(self, *, artifacts=False, output=False):
        os.environ['DOT4QQ_ARTIFACTS_ENABLED'] = '1' if artifacts else '0'
        os.environ['DOT4QQ_TEXT_OUTPUT_ENABLED'] = '1' if output else '0'
        self.write_policy()
        self.app = create_app(self.cfg)
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)
        return self.client

    @staticmethod
    def bridge_auth(): return {'Authorization': 'Bearer ' + 'b' * 40}

    def grant(self, scopes='qq:read qq:reply'):
        verifier = 'v' * 64
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
        resource = self.cfg.oauth_base_url + '/mcp'
        args = dict(response_type='code', client_id=CIMD_STABLE, redirect_uri=REDIRECT_STABLE,
                    code_challenge=challenge, code_challenge_method='S256', state='local-test-state',
                    resource=resource, password=self.cfg.oauth_login_password)
        if scopes is not None: args['scope'] = scopes
        response = self.client.post('/oauth/authorize', data=args, follow_redirects=False)
        self.assertEqual(response.status_code, 303, response.text)
        code = parse_qs(urlsplit(response.headers['location']).query)['code'][0]
        response = self.client.post('/oauth/token', data=dict(grant_type='authorization_code',
            client_id=CIMD_STABLE, redirect_uri=REDIRECT_STABLE, code=code,
            resource=resource, code_verifier=verifier))
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def rpc(self, method, params=None, *, token=None, name=None):
        headers = {'Authorization': 'Bearer ' + (token or 'm' * 40),
                   'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': method}
        if name: headers['Mcp-Name'] = name
        return self.client.post('/mcp', json={'jsonrpc': '2.0', 'id': 1, 'method': method,
            'params': {'_meta': META, **(params or {})}}, headers=headers)

    def call(self, name, args, *, token=None):
        return self.rpc('tools/call', {'name': name, 'arguments': args}, token=token, name=name)

    def upload_text(self, raw='你好，附件。'.encode(), *, message_id='native-1', source_id='file-1', filename='附件.md', **extra):
        return self.client.post('/bridge/artifacts/text', headers=self.bridge_auth(), json={
            'message_id': message_id, 'source_id': source_id, 'filename': filename,
            'content_base64': base64.b64encode(raw).decode(), **extra})
