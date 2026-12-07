"""Reserved file-output seam. The configured gateway supplies its native delivery actions.

Only injected test/verified adapters can send. Nothing registers this as an MCP
tool or attaches it to the QQ send loop. An uncertain send is never repeated.
"""
from __future__ import annotations

import secrets
import hashlib
from dataclasses import dataclass
from typing import Protocol

from dot4qq_connect.common import Fault, digest, identifier
from .policy import ARTIFACT_EXPORT


@dataclass(frozen=True)
class ExportContext:
    principal_id: str
    scopes: frozenset[str]
    allowed_chats: frozenset[str]
    binding_id: str
    binding_generation: int


class VerifiedFileAdapter(Protocol):
    def send_text(self, *, filename: str, content: bytes, chat_id: str,
                  binding_id: str, binding_generation: int) -> str:
        """Return a native QQ message ID only after a verified send ACK."""


class TextExportGateway:
    def __init__(self, store, adapter: VerifiedFileAdapter | None = None, *, enabled=False):
        self.store, self.adapter, self.enabled = store, adapter, enabled

    def send(self, context: ExportContext, *, chat_id, artifact_id, request_id):
        if not self.enabled or self.adapter is None:
            raise Fault('artifact_export_unverified', 403)
        if ARTIFACT_EXPORT not in context.scopes or chat_id not in context.allowed_chats:
            raise Fault('artifact_export_denied', 403)
        identifier(request_id)
        info = self.store.info(chat_id, artifact_id)
        if (info['binding_id'], info['binding_generation']) != (context.binding_id, context.binding_generation):
            raise Fault('artifact_export_binding_changed', 403)
        request_hash = digest({'chat_id': chat_id, 'artifact_id': artifact_id,
                               'binding_id': context.binding_id, 'generation': context.binding_generation})
        with self.store.db() as c:
            c.execute('BEGIN IMMEDIATE')
            old = c.execute('SELECT * FROM artifact_exports WHERE principal_id=? AND request_id=?',
                            (context.principal_id, request_id)).fetchone()
            if old:
                if old['request_hash'] != request_hash:
                    raise Fault('artifact_export_conflict', 409)
                # A crash between send and ACK persistence also requires review.
                return {'export_id': old['export_id'], 'state': 'unknown' if old['state'] == 'sending' else old['state'],
                        'native_message_id': old['native_message_id'], 'replayed': True}
            export_id = 'export_' + secrets.token_hex(16)
            raw = c.execute('SELECT content FROM text_artifacts WHERE artifact_id=? AND chat_id=?',
                            (artifact_id, chat_id)).fetchone()
            if raw is None:
                raise Fault('artifact_not_found', 404)
            content = bytes(raw[0])
            if hashlib.sha256(content).hexdigest() != info['sha256']:
                raise Fault('artifact_integrity_failed', 409)
            c.execute('INSERT INTO artifact_exports VALUES(?,?,?,?,?,?,?)',
                      (export_id, context.principal_id, request_id, request_hash,
                       artifact_id, 'sending', None))
        state, native = 'unknown', None
        try:
            native = self.adapter.send_text(filename=info['filename'], content=content,
                chat_id=chat_id, binding_id=context.binding_id, binding_generation=context.binding_generation)
            if not isinstance(native, str) or not native or len(native) > 128:
                native = None
            else:
                state = 'acked'
        except Exception:
            # Outcome may be ambiguous. No fresh send, even after process restart.
            pass
        with self.store.db() as c:
            c.execute('UPDATE artifact_exports SET state=?,native_message_id=? WHERE export_id=?',
                      (state, native, export_id))
        return {'export_id': export_id, 'state': state, 'native_message_id': native, 'replayed': False}
