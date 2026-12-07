from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from tests.support import ROOT
from dot4qq_weixin_gateway.state import capture_pairing
from dot4qq_core.weixin_binding import Binding, FAMILY_ADAPTER_PREFIX, FAMILY_PRINCIPAL_PREFIX
from dot4qq_core.weixin_permissions import MediaPermissions
from scripts.weixin_binding import begin, confirm, revoke_family
from scripts.prepare_weixin_private import prepare
from scripts.weixin_permissions import main as configure_permissions


class PairingTests(unittest.TestCase):
    def setUp(self):
        # This workstation tracks its HOME as a dotfiles Git repository; use a truly external directory.
        self.tmp = tempfile.TemporaryDirectory(prefix='weixin-pairing-test-', dir=ROOT.parent); self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name); self.directory = self.base / 'private'
        self.config = self.base / 'gateway-fixture.json'
        self.config.write_text(json.dumps({'platform': [{'id': 'wx-a', 'type': 'weixin_oc',
            'weixin_oc_account_id': 'qr-verified-bot', 'weixin_oc_token': 'private-token-fixture'}]}), encoding='utf-8-sig')

    def candidate(self):
        started = begin(self.directory, self.config, 'wx-a')
        phrase = Path(started['private_message_file']).read_text()
        self.assertNotIn('private-token-fixture', json.dumps(started))
        self.assertTrue(capture_pairing(self.directory / 'pairing.private.json', adapter_id='wx-a',
            account_id='qr-verified-bot', user_id='official-user-id', session_id='official-user-id', message=phrase))
        self.assertFalse((self.directory / 'binding.private.json').exists())
        return json.loads((self.directory / 'candidate.private.json').read_text())

    def test_scan_identity_plus_observed_session_needs_explicit_confirmation(self):
        candidate = self.candidate()
        result = confirm(self.directory, self.config, candidate['fingerprint'])
        binding = Binding.load(result['binding_file'])
        self.assertEqual(binding.user_id, 'official-user-id')
        self.assertEqual(binding.account_id, 'qr-verified-bot')
        self.assertIsNone(binding.expires_at)
        self.assertIsNone(result['expires_at'])
        self.assertFalse(result['QQ_permissions_inherited'])
        self.assertFalse((self.directory / 'pairing-message.private.txt').exists())
        self.assertNotIn('private-token-fixture', Path(result['binding_file']).read_text())
        with self.assertRaisesRegex(ValueError, 'weixin_family_binding_required'):
            revoke_family(self.directory)
        self.assertTrue(Path(result['binding_file']).exists())

    def test_family_setup_is_disabled_and_pairing_uses_family_identity(self):
        directory = self.base / 'parent'
        result = prepare(directory, 'https://parent.example.test', 'parent')
        adapter = FAMILY_ADAPTER_PREFIX + 'parent'
        self.assertEqual(result['adapter_id'], adapter)
        self.assertFalse(result['default_enabled'])
        settings = json.loads((directory / 'gateway.private.json').read_text())
        self.assertFalse(settings['enabled'])
        self.assertFalse(settings['media_enabled'])
        self.assertNotIn(settings['bridge_token'], json.dumps(result))
        env = Path(result['private_env']).read_text()
        self.assertIn("DOT4QQ_WEIXIN_ENABLED='0'", env)
        self.assertIn("DOT4QQ_WEIXIN_ROLE='family'", env)
        self.assertIn("DOT4QQ_WEIXIN_MEDIA_ENABLED='0'", env)
        self.assertIn("DOT4QQ_WEIXIN_DEVICES_ENABLED='0'", env)

        self.config.write_text(json.dumps({'platform': [{'id': adapter, 'type': 'weixin_oc',
            'weixin_oc_account_id': 'paired-family-bot', 'weixin_oc_token': 'qr-secret-fixture'}]}), encoding='utf-8')
        started = begin(directory / 'binding', self.config, adapter)
        phrase = Path(started['private_message_file']).read_text()
        request = directory / 'binding/pairing.private.json'
        self.assertFalse(capture_pairing(request, adapter_id=adapter, account_id='wrong-bot',
            user_id='family-user', session_id='family-user', message=phrase))
        self.assertTrue(capture_pairing(request, adapter_id=adapter, account_id='paired-family-bot',
            user_id='family-user', session_id='family-user', message=phrase))
        candidate = json.loads((directory / 'binding/candidate.private.json').read_text())
        binding_path = directory / 'binding/binding.private.json'
        self.assertFalse(binding_path.exists())
        approved = confirm(directory / 'binding', self.config, candidate['fingerprint'])
        binding = Binding.load(binding_path)
        self.assertEqual(approved['role'], 'family')
        self.assertEqual(binding.principal, FAMILY_PRINCIPAL_PREFIX + binding.generation)
        self.assertEqual(revoke_family(directory / 'binding')['phase'], 'revoked')
        self.assertFalse(binding_path.exists())

    def test_family_permission_cli_grants_private_attachments_and_rejects_devices(self):
        self.directory.mkdir()
        generation = 'c' * 32
        binding = Binding(FAMILY_ADAPTER_PREFIX + 'parent', 'fixture-bot', 'fixture-parent', 'fixture-parent',
                          generation, None, principal=FAMILY_PRINCIPAL_PREFIX + generation)
        path = self.directory / 'binding.private.json'
        path.write_text(json.dumps(binding.document()), encoding='utf-8')
        command = ['weixin_permissions.py', 'set', '--directory', str(self.directory)]
        with patch('sys.argv', [*command, '--receive', 'image', 'voice', 'file', '--send', 'image', 'file']), redirect_stdout(io.StringIO()):
            configure_permissions()
        for option in (('--send', 'voice'), ('--ssh-grants', 'unused.json'),
                       ('--query-device', 'test'), ('--codex-trial-device', 'test')):
            with patch('sys.argv', [*command, *option]), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                configure_permissions()
        policy = MediaPermissions.load(path, generation, role='family')
        self.assertEqual(policy.receive, {'image', 'voice'})
        self.assertEqual(policy.send, {'image'})
        opted_in = MediaPermissions.load(path, generation, role='family', family_documents=True)
        self.assertEqual(opted_in.receive, {'image', 'voice', 'file'})
        self.assertEqual(opted_in.send, {'image', 'file'})

    def test_wrong_scan_account_and_other_session_cannot_capture(self):
        started = begin(self.directory, self.config, 'wx-a'); phrase = Path(started['private_message_file']).read_text()
        for account, session in [('different-bot', 'user'), ('qr-verified-bot', 'another-session')]:
            self.assertFalse(capture_pairing(self.directory / 'pairing.private.json', adapter_id='wx-a',
                account_id=account, user_id='user', session_id=session, message=phrase))

    def test_candidate_tampering_or_account_change_rejected_before_binding(self):
        candidate = self.candidate(); candidate['user_id'] = candidate['session_id'] = 'another-user'
        (self.directory / 'candidate.private.json').write_text(json.dumps(candidate))
        with self.assertRaises(ValueError): confirm(self.directory, self.config, candidate['fingerprint'])
        self.assertFalse((self.directory / 'binding.private.json').exists())

    def test_expired_pairing_or_wrong_phrase_does_not_capture(self):
        begin(self.directory, self.config, 'wx-a')
        request = self.directory / 'pairing.private.json'
        self.assertFalse(capture_pairing(request, adapter_id='wx-a', account_id='qr-verified-bot',
            user_id='user', session_id='user', message='not-the-operator-proof'))
        value = json.loads(request.read_text()); value['expires_at'] = 1; request.write_text(json.dumps(value))
        self.assertFalse(capture_pairing(request, adapter_id='wx-a', account_id='qr-verified-bot',
            user_id='user', session_id='user', message=(self.directory / 'pairing-message.private.txt').read_text()))

    def test_private_trial_setup_uses_new_distinct_secrets_and_disabled_flags(self):
        result = prepare(self.base / 'new-private', 'https://weixin.example.test')
        values = {}
        for line in Path(result['private_env']).read_text().splitlines():
            key, value = line.split('=', 1); values[key] = value.strip("'")
        keys = ('MCP_TOKEN', 'INGEST_TOKEN', 'ADMIN_TOKEN', 'OAUTH_LOGIN_PASSWORD', 'DOT4QQ_WEIXIN_BRIDGE_TOKEN')
        self.assertEqual(len({values[k] for k in keys}), 5)
        self.assertEqual(values['DOT4QQ_WEIXIN_ENABLED'], '0')
        self.assertNotIn(values['DOT4QQ_WEIXIN_BRIDGE_TOKEN'], json.dumps(result))
