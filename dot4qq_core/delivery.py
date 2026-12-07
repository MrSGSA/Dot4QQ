"""Durable, bounded text-file outbox. Sending is never automatically replayed.

Only the fixed authenticated bridge can claim/begin/ack. The MCP caller gets
metadata and truthful delivery states, never a raw QQ upload URL or local path.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

from dot4qq_connect.common import Fault, digest, identifier
from .artifacts import validate_text
from .policy import ARTIFACT_EXPORT


class TextDeliveryQueue:
    required_scope = ARTIFACT_EXPORT

    def validate_content(self, filename, raw):
        validate_text(raw)

    def __init__(self, store, authorize_turn=None, *, multiple=False):
        self.store = store
        self.authorize_turn = authorize_turn
        self.multiple = multiple
        with store.db() as c:
            c.executescript('''CREATE TABLE IF NOT EXISTS artifact_export_jobs(
                export_id TEXT PRIMARY KEY, chat_id TEXT NOT NULL,
                binding_id TEXT NOT NULL, binding_generation INTEGER NOT NULL,
                filename TEXT NOT NULL, sha256 TEXT NOT NULL, bytes INTEGER NOT NULL,
                created_at REAL NOT NULL, expires_at REAL NOT NULL,
                claim_hash TEXT, claim_expires_at REAL, ack_hash TEXT,
                source_key TEXT NOT NULL UNIQUE);
                CREATE INDEX IF NOT EXISTS artifact_export_jobs_order ON artifact_export_jobs(created_at);
                CREATE TABLE IF NOT EXISTS artifact_export_origins(
                    export_id TEXT PRIMARY KEY REFERENCES artifact_exports(export_id),
                    source_key TEXT NOT NULL, turn_id TEXT);
                CREATE INDEX IF NOT EXISTS artifact_export_origins_source ON artifact_export_origins(source_key);
            ''')
            # Additive migration: preserve the original UNIQUE source key and
            # every byte of existing jobs. Old code can still see each source's
            # first job after a guarded rollback. New jobs populate both tables
            # atomically; legacy rows do not have a known originating turn.
            c.execute('''INSERT OR IGNORE INTO artifact_export_origins(export_id,source_key)
                SELECT export_id,source_key FROM artifact_export_jobs''')

    @staticmethod
    def source_jobs(c, source_key):
        return c.execute('''SELECT j.export_id,j.sha256,j.filename FROM artifact_export_jobs j
            JOIN artifact_export_origins o ON o.export_id=j.export_id WHERE o.source_key=?''',
            (source_key,)).fetchall()

    @staticmethod
    def _row(c, export_id):
        identifier(export_id)
        row = c.execute('''SELECT e.*,j.chat_id,j.binding_id,j.binding_generation,
            j.filename,j.sha256,j.bytes,j.created_at,j.expires_at,
            j.claim_hash,j.claim_expires_at,j.ack_hash
            FROM artifact_exports e JOIN artifact_export_jobs j ON j.export_id=e.export_id
            WHERE e.export_id=?''', (export_id,)).fetchone()
        if row is None: raise Fault('artifact_export_not_found', 404)
        return row

    def _view(self, row, *, replayed=False):
        state = row['state']
        if state in ('queued', 'claimed') and row['expires_at'] <= self.store.clock(): state = 'expired'
        if state == 'sending' and row['claim_expires_at'] <= self.store.clock(): state = 'needs_review'
        return {k: row[k] for k in ('export_id', 'artifact_id', 'chat_id', 'filename', 'bytes',
            'created_at', 'expires_at', 'native_message_id')} | {
            'state': state, 'delivery_confirmed': state == 'sent',
            'requires_review': state == 'needs_review', 'replayed': replayed}

    def enqueue(self, context, *, chat_id, artifact_id, request_id, turn_id):
        identifier(chat_id); identifier(artifact_id); identifier(request_id); identifier(turn_id)
        if self.required_scope not in context.scopes or chat_id not in context.allowed_chats:
            raise Fault('artifact_export_denied', 403)
        fingerprint = digest({'chat_id': chat_id, 'artifact_id': artifact_id, 'turn_id': turn_id,
            'binding_id': context.binding_id, 'generation': context.binding_generation})
        with self.store.db() as c:
            c.execute('BEGIN IMMEDIATE')
            old = c.execute('SELECT export_id,request_hash FROM artifact_exports WHERE principal_id=? AND request_id=?',
                            (context.principal_id, request_id)).fetchone()
            if old:
                if old['request_hash'] != fingerprint: raise Fault('artifact_export_conflict', 409)
                return self._view(self._row(c, old['export_id']), replayed=True)
            if self.authorize_turn is None: raise Fault('artifact_export_turn_required', 403)
            source_key = identifier(self.authorize_turn(context.principal_id, chat_id, turn_id))
            previous = self.source_jobs(c, source_key)
            if previous and not self.multiple:
                raise Fault('artifact_export_source_already_queued', 409)
            info = c.execute('SELECT * FROM text_artifacts WHERE artifact_id=? AND chat_id=?', (artifact_id, chat_id)).fetchone()
            if info is None: raise Fault('artifact_not_found', 404)
            if self.multiple:
                if any(r['sha256'] == info['sha256'] and r['filename'] == info['filename'] for r in previous):
                    raise Fault('artifact_export_duplicate_content', 409)
                if len(previous) >= 16: raise Fault('artifact_export_source_limit', 429)
            if ((info['binding_id'], info['binding_generation']) != (context.binding_id, context.binding_generation)
                    or (context.binding_id, context.binding_generation) != (self.store.binding_id, self.store.generation)):
                raise Fault('artifact_export_binding_changed', 403)
            now = self.store.clock()
            if info['expires_at'] <= now: raise Fault('artifact_expired', 410)
            raw = bytes(info['content']); self.validate_content(info['filename'], raw)
            if hashlib.sha256(raw).hexdigest() != info['sha256']: raise Fault('artifact_integrity_failed', 409)
            if c.execute('SELECT COUNT(*) FROM artifact_export_jobs').fetchone()[0] >= 4096:
                raise Fault('artifact_export_journal_full', 507)
            pending = c.execute("SELECT COUNT(*) FROM artifact_exports e JOIN artifact_export_jobs j ON j.export_id=e.export_id WHERE j.chat_id=? AND e.state IN ('queued','claimed','sending') AND j.expires_at>?", (chat_id, now)).fetchone()[0]
            if pending >= 8: raise Fault('artifact_export_queue_full', 429)
            eid = 'export_' + secrets.token_hex(16)
            c.execute('INSERT INTO artifact_exports VALUES(?,?,?,?,?,?,?)',
                      (eid, context.principal_id, request_id, fingerprint, artifact_id, 'queued', None))
            job_source = ('multi_' + digest({'source': source_key, 'export_id': eid})) if previous else source_key
            c.execute('INSERT INTO artifact_export_jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (eid, chat_id, context.binding_id, context.binding_generation, info['filename'], info['sha256'],
                 info['bytes'], now, min(info['expires_at'], now + 300), None, None, None, job_source))
            c.execute('INSERT INTO artifact_export_origins VALUES(?,?,?)', (eid, source_key, turn_id))
            return self._view(self._row(c, eid))

    def status(self, principal_id, chat_id, export_id):
        identifier(chat_id)
        with self.store.db() as c:
            row = self._row(c, export_id)
            if row['principal_id'] != principal_id or row['chat_id'] != chat_id:
                raise Fault('artifact_export_not_found', 404)
            return self._view(row)

    def claim(self, principal_id, chat_id):
        now = self.store.clock()
        with self.store.db() as c:
            c.execute('BEGIN IMMEDIATE')
            rows = c.execute('''SELECT e.export_id FROM artifact_exports e JOIN artifact_export_jobs j
                ON j.export_id=e.export_id WHERE e.principal_id=? AND j.chat_id=?
                AND j.binding_id=? AND j.binding_generation=? AND j.expires_at>?
                AND (e.state='queued' OR (e.state='claimed' AND j.claim_expires_at<=?))
                ORDER BY j.created_at,j.rowid LIMIT 8''',
                (principal_id, chat_id, self.store.binding_id, self.store.generation, now, now)).fetchall()
            selected = None
            for candidate in rows:
                row = self._row(c, candidate['export_id'])
                try:
                    self._authorize_job_origin(c, row)
                except Fault:
                    c.execute("UPDATE artifact_exports SET state='expired' WHERE export_id=?", (row['export_id'],))
                    continue
                selected = row
                break
            if selected is None: return None
            eid, token = selected['export_id'], secrets.token_urlsafe(32)
            c.execute("UPDATE artifact_exports SET state='claimed' WHERE export_id=?", (eid,))
            c.execute('UPDATE artifact_export_jobs SET claim_hash=?,claim_expires_at=? WHERE export_id=?',
                      (hashlib.sha256(token.encode()).hexdigest(), min(now + 60, self._row(c, eid)['expires_at']), eid))
            row = self._row(c, eid)
            return self._view(row) | {'claim_token': token, 'binding_id': row['binding_id'],
                'binding_generation': row['binding_generation']}

    def _authorize_job_origin(self, c, row):
        origin = c.execute('SELECT turn_id,source_key FROM artifact_export_origins WHERE export_id=?',
                           (row['export_id'],)).fetchone()
        if origin and origin['turn_id'] and origin['turn_id'].startswith(('codexjob_','sshtask_')):
            if self.authorize_turn is None or self.authorize_turn(row['principal_id'], row['chat_id'], origin['turn_id']) != origin['source_key']:
                raise Fault('codex_result_source_denied', 403)

    def _claimed(self, c, chat_id, export_id, token, *, before_send=False, principal_id=None):
        row = self._row(c, export_id)
        supplied = hashlib.sha256(token.encode()).hexdigest() if isinstance(token, str) and 32 <= len(token) <= 128 else ''
        if (row['chat_id'] != chat_id or (principal_id is not None and row['principal_id'] != principal_id)
                or not supplied or not row['claim_hash']
                or not hmac.compare_digest(supplied, row['claim_hash'])
                or (row['binding_id'], row['binding_generation']) != (self.store.binding_id, self.store.generation)):
            raise Fault('artifact_export_claim_denied', 403)
        if before_send and (row['state'] != 'claimed' or row['claim_expires_at'] <= self.store.clock()
                            or row['expires_at'] <= self.store.clock()):
            raise Fault('artifact_export_claim_expired', 409)
        if before_send:self._authorize_job_origin(c, row)
        return row

    def payload(self, chat_id, export_id, token, principal_id):
        with self.store.db() as c:
            row = self._claimed(c, chat_id, export_id, token, before_send=True, principal_id=principal_id)
            raw = c.execute('SELECT content FROM text_artifacts WHERE artifact_id=? AND chat_id=?',
                            (row['artifact_id'], chat_id)).fetchone()
            if raw is None: raise Fault('artifact_not_found', 404)
            content = bytes(raw['content']); self.validate_content(row['filename'], content)
            if len(content) != row['bytes'] or hashlib.sha256(content).hexdigest() != row['sha256']:
                raise Fault('artifact_integrity_failed', 409)
            return self._view(row) | {'sha256': row['sha256'], 'content_base64': base64.b64encode(content).decode(),
                'binding_id': row['binding_id'], 'binding_generation': row['binding_generation']}

    def begin(self, chat_id, export_id, token, principal_id):
        with self.store.db() as c:
            c.execute('BEGIN IMMEDIATE')
            self._claimed(c, chat_id, export_id, token, before_send=True, principal_id=principal_id)
            c.execute("UPDATE artifact_exports SET state='sending' WHERE export_id=?", (export_id,))
            c.execute('UPDATE artifact_export_jobs SET claim_expires_at=? WHERE export_id=?',
                      (self.store.clock() + 90, export_id))
            return self._view(self._row(c, export_id))

    def ack(self, chat_id, export_id, token, delivered, native_message_id):
        if type(delivered) is not bool: raise Fault('invalid_export_ack')
        if delivered:
            if (not isinstance(native_message_id, str) or len(native_message_id) > 32
                    or re.fullmatch(r'-?[0-9]+', native_message_id) is None or int(native_message_id) == 0):
                raise Fault('invalid_export_native_id')
        elif native_message_id is not None: raise Fault('invalid_export_ack')
        fingerprint = digest({'delivered': delivered, 'native_message_id': native_message_id})
        with self.store.db() as c:
            c.execute('BEGIN IMMEDIATE')
            row = self._claimed(c, chat_id, export_id, token)
            if row['ack_hash']:
                if row['ack_hash'] != fingerprint: raise Fault('artifact_export_ack_conflict', 409)
                return self._view(row, replayed=True) | {'ok': True}
            if row['state'] not in ('claimed', 'sending'): raise Fault('artifact_export_ack_conflict', 409)
            if delivered and row['state'] != 'sending': raise Fault('artifact_export_not_begun', 409)
            c.execute('UPDATE artifact_exports SET state=?,native_message_id=? WHERE export_id=?',
                      ('sent' if delivered else 'needs_review', native_message_id, export_id))
            c.execute('UPDATE artifact_export_jobs SET ack_hash=? WHERE export_id=?', (fingerprint, export_id))
            return self._view(self._row(c, export_id)) | {'ok': True}
