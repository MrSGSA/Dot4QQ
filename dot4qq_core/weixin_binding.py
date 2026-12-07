"""Verified official-Weixin identity, never a nickname or QQ grant."""
from __future__ import annotations
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import time

FAMILY_ADAPTER_PREFIX = 'ruby-weixin-family-'
FAMILY_SLOT = re.compile(r'[a-z0-9][a-z0-9-]{0,23}\Z')
FAMILY_PRINCIPAL_PREFIX = 'oauth:weixin-family:'


def identifier(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 256 or any(ord(c) < 33 for c in value):
        raise ValueError('invalid_weixin_identifier')
    return value


@dataclass(frozen=True)
class Binding:
    adapter_id: str
    account_id: str
    user_id: str
    session_id: str
    generation: str
    expires_at: int | None
    principal: str = 'oauth:owner'
    schema_version: int = 1

    def __post_init__(self):
        for field in ('adapter_id', 'account_id', 'user_id', 'session_id'):
            identifier(getattr(self, field))
        if not re.fullmatch(r'[a-f0-9]{32}', self.generation):
            raise ValueError('invalid_weixin_binding_generation')
        valid_expiry = self.expires_at is None or (type(self.expires_at) is int and self.expires_at > 0)
        is_family = self.adapter_id.startswith(FAMILY_ADAPTER_PREFIX)
        if is_family and not FAMILY_SLOT.fullmatch(self.adapter_id[len(FAMILY_ADAPTER_PREFIX):]):
            raise ValueError('invalid_weixin_family_adapter')
        expected = FAMILY_PRINCIPAL_PREFIX + self.generation if is_family else 'oauth:owner'
        if self.schema_version != 1 or self.principal != expected or not valid_expiry:
            raise ValueError('invalid_weixin_binding')
        if self.session_id != self.user_id:
            raise ValueError('only_official_private_sessions_supported')

    @property
    def role(self):
        return 'owner' if self.principal == 'oauth:owner' else 'family'

    @property
    def chat_id(self):
        material = [self.adapter_id, self.account_id, self.user_id, self.session_id, self.generation]
        return 'weixin-private-' + hashlib.sha256(json.dumps(material, separators=(',', ':')).encode()).hexdigest()[:32]

    def check_active(self):
        if self.expires_at is not None and self.expires_at <= time.time():
            raise ValueError('weixin_binding_expired')
        return self

    @classmethod
    def load(cls, path):
        file = Path(path)
        if file.is_symlink() or not file.is_file() or file.stat().st_size > 8192:
            raise ValueError('weixin_binding_unavailable')
        try:
            return cls(**json.loads(file.read_text(encoding='utf-8'))).check_active()
        except (TypeError, json.JSONDecodeError):
            raise ValueError('invalid_weixin_binding') from None

    def document(self):
        return asdict(self)

    def matches(self, route):
        return isinstance(route, dict) and route == {
            'adapter_id': self.adapter_id, 'account_id': self.account_id,
            'user_id': self.user_id, 'session_id': self.session_id,
            'generation': self.generation}

    def route(self):
        return {key: getattr(self, key) for key in ('adapter_id', 'account_id', 'user_id', 'session_id', 'generation')}
