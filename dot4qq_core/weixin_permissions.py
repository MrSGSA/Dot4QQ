"""Shared authorization requirements for the Weixin bridge and its MCP service."""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path

READ, REPLY = 'weixin:read', 'weixin:reply'
CHAT_SCOPES = frozenset({READ, REPLY})
MEDIA_KINDS = frozenset({'image', 'file', 'voice'})
FAMILY_MEDIA_RECEIVE = frozenset({'image', 'voice'})
FAMILY_MEDIA_SEND = frozenset({'image'})
MEDIA_READ = 'weixin:media.read'
MEDIA_REPLY = 'weixin:media.reply'
DOCUMENT_READ = 'weixin:files.read'
DOCUMENT_REPLY = 'weixin:files.reply'
DOCUMENT_SCOPES = frozenset({DOCUMENT_READ, DOCUMENT_REPLY})
MAX_MEDIA_BYTES = 4 * 1024 * 1024
MAX_ATTACHMENTS = 2
MAX_WIRE_BYTES = ((MAX_MEDIA_BYTES + 2) // 3) * 4 + 32768


def require_family_host_isolation():
    # There is no verified Ruby runtime integration for these restrictions yet.
    # A local config flag, subscription, or instruction cannot establish them.
    raise RuntimeError('weixin_family_host_isolation_unavailable')


def shared_ruby_trial_allowed(binding_path, binding):
    """Read an operator's explicit approval for this verified binding to share Ruby's existing context."""
    if binding.role != 'family':
        return False
    path = Path(binding_path).with_name('shared-ruby-trial.private.json')
    try:
        if not path.is_symlink() and path.is_file() and path.stat().st_size <= 2048:
            approval = json.loads(path.read_bytes())
            return (isinstance(approval, dict) and approval.keys() == {'generation', 'enabled'}
                    and approval['generation'] == binding.generation and approval['enabled'] is True)
    except (ValueError, OSError):
        pass
    return False


def permission_path(binding_path):
    return Path(binding_path).with_name('permissions.private.json')


@dataclass(frozen=True)
class MediaPermissions:
    receive: frozenset[str] = frozenset()
    send: frozenset[str] = frozenset()

    @staticmethod
    def _kinds(value):
        if (not isinstance(value, list) or any(not isinstance(kind, str) or kind not in MEDIA_KINDS for kind in value)
                or len(set(value)) != len(value)):
            raise ValueError('invalid_weixin_media_permissions')
        return frozenset(value)

    @classmethod
    def parse(cls, data, generation):
        if (not isinstance(data, dict) or data.keys() != {'version', 'generation', 'receive', 'send'}
                or type(data['version']) is not int or data['version'] != 1 or data['generation'] != generation):
            raise ValueError('invalid_weixin_media_permissions')
        return cls(cls._kinds(data['receive']), cls._kinds(data['send']))

    @classmethod
    def load(cls, binding_path, generation, *, role='owner', family_documents=False):
        path = permission_path(binding_path)
        try:
            if not path.is_symlink() and path.is_file() and path.stat().st_size <= 2048:
                policy = cls.parse(json.loads(path.read_bytes()), generation)
                if role == 'family':
                    documents = {'file'} if family_documents else set()
                    return cls(policy.receive & (FAMILY_MEDIA_RECEIVE | documents),
                               policy.send & (FAMILY_MEDIA_SEND | documents))
                return policy
        except (ValueError, OSError):
            pass
        # Missing, malformed or from a preceding binding. Existing text remains available.
        return cls()

    def document(self, generation):
        return {'version': 1, 'generation': generation, 'receive': sorted(self.receive), 'send': sorted(self.send)}


def safe_media_name(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 120 or value.startswith('.') or value.endswith((' ', '.'))
            or any(c in '/\\:*?"<>|' or not c.isprintable() for c in value)
            or not re.search(r'\.[A-Za-z0-9]{1,5}\Z', value)):
        raise ValueError('invalid_weixin_media_filename')
    return value


def decode_media(value):
    if (not isinstance(value, dict) or value.keys() != {'kind', 'name', 'data'}
            or not isinstance(value['kind'], str) or value['kind'] not in MEDIA_KINDS
            or not isinstance(value['data'], str) or len(value['data']) > MAX_WIRE_BYTES):
        raise ValueError('invalid_weixin_media')
    name = safe_media_name(value['name'])
    try:
        raw = base64.b64decode(value['data'], validate=True)
    except ValueError as exc:
        raise ValueError('invalid_weixin_media_encoding') from exc
    if not 1 <= len(raw) <= MAX_MEDIA_BYTES:
        raise ValueError('invalid_weixin_media_size')
    return value['kind'], name, raw
