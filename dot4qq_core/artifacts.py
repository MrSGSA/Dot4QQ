"""Bounded UTF-8 text artifacts in a separate SQLite DB. No caller file paths."""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from dot4qq_connect.common import Fault, digest, identifier, integer

MAX_TEXT_BYTES = 1024 * 1024
MAX_GENERATED_BYTES = 64 * 1024
TEXT_EXTENSIONS = frozenset({
    '.txt', '.md', '.py', '.js', '.ts', '.tsx', '.jsx', '.json', '.yaml', '.yml',
    '.toml', '.ini', '.cfg', '.csv', '.html', '.css', '.sql', '.rs', '.go', '.c',
    '.cpp', '.h', '.sh', '.ps1', '.java', '.xml',
})


def text_filename(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 120 or value in ('.', '..')
            or any(c in '/\\:' or ord(c) < 32 or ord(c) == 127 for c in value)
            or value.endswith((' ', '.'))
            or PurePosixPath(value.lower()).suffix not in TEXT_EXTENSIONS):
        raise Fault('unsupported_text_filename')
    return value


def opaque_text(value, maximum=256):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or any(ord(c) < 32 for c in value):
        raise Fault('invalid_artifact_reference')
    return value


def validate_text(raw):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_TEXT_BYTES:
        raise Fault('text_artifact_size_exceeded', 413)
    if raw.startswith((b'MZ', b'\x7fELF', b'%PDF-', b'PK\x03\x04', b'\x89PNG', b'\xff\xd8', b'GIF8')):
        raise Fault('binary_content_not_supported', 415)
    try:
        value = raw.decode('utf-8-sig', errors='strict')
    except UnicodeError as exc:
        raise Fault('utf8_text_required', 415) from exc
    if any((ord(c) < 32 and c not in '\r\n\t') or ord(c) == 127 for c in value):
        raise Fault('binary_content_not_supported', 415)
    return value


class ArtifactStore:
    """Original bytes and metadata commit atomically. Fixed quotas fail closed.

    GC is explicit and requires a server supplied protection check. Pending
    messages and open turns must be protected by that check.
    """

    def __init__(self, path, *, binding_id, binding_generation=1, clock=time.time,
                 chat_quota=16 * MAX_TEXT_BYTES, total_quota=64 * MAX_TEXT_BYTES):
        self.path, self.clock = Path(path), clock
        self.binding_id = identifier(binding_id)
        self.generation = integer(binding_generation, 1, 2**31 - 1)
        self.chat_quota = integer(chat_quota, 1, 1024 * MAX_TEXT_BYTES)
        self.total_quota = integer(total_quota, self.chat_quota, 4096 * MAX_TEXT_BYTES)
        if self.path.is_symlink():
            raise Fault('artifact_db_symlink_denied')
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.db() as c:
            c.executescript('''
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS artifact_schema(version INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS text_artifacts(
                    artifact_id TEXT PRIMARY KEY, chat_id TEXT NOT NULL,
                    message_id TEXT NOT NULL, source_hash TEXT NOT NULL,
                    request_hash TEXT NOT NULL, filename TEXT NOT NULL,
                    sha256 TEXT NOT NULL, bytes INTEGER NOT NULL, content BLOB NOT NULL,
                    created_at REAL NOT NULL, expires_at REAL NOT NULL,
                    binding_id TEXT NOT NULL, binding_generation INTEGER NOT NULL,
                    UNIQUE(chat_id, message_id, source_hash));
                CREATE TABLE IF NOT EXISTS artifact_exports(
                    export_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL,
                    request_id TEXT NOT NULL, request_hash TEXT NOT NULL,
                    artifact_id TEXT NOT NULL, state TEXT NOT NULL,
                    native_message_id TEXT, UNIQUE(principal_id, request_id));
                CREATE TABLE IF NOT EXISTS artifact_drafts(
                    principal_id TEXT NOT NULL, request_id TEXT NOT NULL,
                    request_hash TEXT NOT NULL, artifact_id TEXT NOT NULL,
                    PRIMARY KEY(principal_id, request_id));
            ''')
            versions = [r[0] for r in c.execute('SELECT version FROM artifact_schema')]
            if versions and versions != [1]:
                raise Fault('unsupported_artifact_schema')
            if not versions:
                c.execute('INSERT INTO artifact_schema VALUES(1)')
        self.path.chmod(0o600)

    @contextmanager
    def db(self):
        c = sqlite3.connect(self.path, timeout=5)
        c.row_factory = sqlite3.Row
        try:
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    @staticmethod
    def _view(row):
        return {k: row[k] for k in ('artifact_id', 'chat_id', 'message_id', 'filename',
                'sha256', 'bytes', 'created_at', 'expires_at', 'binding_id', 'binding_generation')}

    def put_text(self, chat_id, message_id, source_id, filename, raw):
        identifier(chat_id); opaque_text(message_id, 128); opaque_text(source_id)
        text_filename(filename); validate_text(raw)
        sha = hashlib.sha256(raw).hexdigest()
        source_hash = hashlib.sha256(source_id.encode()).hexdigest()
        fingerprint = digest({'filename': filename, 'sha256': sha, 'binding_id': self.binding_id,
                              'generation': self.generation})
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            old = c.execute('SELECT * FROM text_artifacts WHERE chat_id=? AND message_id=? AND source_hash=?',
                            (chat_id, message_id, source_hash)).fetchone()
            if old:
                if old['request_hash'] != fingerprint:
                    raise Fault('artifact_idempotency_conflict', 409)
                return {**self._view(old), 'replayed': True, 'untrusted_content': True}
            count, chat_bytes = c.execute('SELECT COUNT(*),COALESCE(SUM(bytes),0) FROM text_artifacts WHERE chat_id=?', (chat_id,)).fetchone()
            total_count, total = c.execute('SELECT COUNT(*),COALESCE(SUM(bytes),0) FROM text_artifacts').fetchone()
            if (chat_bytes + len(raw) > self.chat_quota or total + len(raw) > self.total_quota
                    or count >= 4096 or total_count >= 16384):
                raise Fault('artifact_quota_exceeded', 507)
            aid = 'artifact_' + secrets.token_hex(16)
            now = self.clock()
            c.execute('INSERT INTO text_artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                      (aid, chat_id, message_id, source_hash, fingerprint, filename, sha, len(raw),
                       raw, now, now + 7 * 86400, self.binding_id, self.generation))
            row = c.execute('SELECT * FROM text_artifacts WHERE artifact_id=?', (aid,)).fetchone()
            return {**self._view(row), 'replayed': False, 'untrusted_content': True}

    def put_generated(self, principal_id, chat_id, request_id, filename, text):
        """Create managed text from explicit tool text, never a path or URL."""
        opaque_text(principal_id, 128); identifier(chat_id); identifier(request_id)
        text_filename(filename)
        if not isinstance(text, str): raise Fault('generated_text_required')
        try: raw = text.encode('utf-8')
        except UnicodeError as exc: raise Fault('utf8_text_required') from exc
        if not 1 <= len(raw) <= MAX_GENERATED_BYTES: raise Fault('generated_text_size_exceeded', 413)
        validate_text(raw)
        sha = hashlib.sha256(raw).hexdigest()
        fingerprint = digest({'chat_id': chat_id, 'filename': filename, 'sha256': sha,
            'binding_id': self.binding_id, 'generation': self.generation})
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            old = c.execute('SELECT * FROM artifact_drafts WHERE principal_id=? AND request_id=?',
                            (principal_id, request_id)).fetchone()
            if old:
                if old['request_hash'] != fingerprint: raise Fault('artifact_idempotency_conflict', 409)
                row = c.execute('SELECT * FROM text_artifacts WHERE artifact_id=?', (old['artifact_id'],)).fetchone()
                if row is None: raise Fault('generated_artifact_expired', 410)
                return {**self._view(row), 'replayed': True, 'untrusted_content': True}
            count, size = c.execute('SELECT COUNT(*),COALESCE(SUM(bytes),0) FROM text_artifacts WHERE chat_id=?', (chat_id,)).fetchone()
            total_count, total = c.execute('SELECT COUNT(*),COALESCE(SUM(bytes),0) FROM text_artifacts').fetchone()
            if (size + len(raw) > self.chat_quota or total + len(raw) > self.total_quota
                    or count >= 4096 or total_count >= 16384): raise Fault('artifact_quota_exceeded', 507)
            if c.execute('SELECT COUNT(*) FROM artifact_drafts').fetchone()[0] >= 16384:
                raise Fault('artifact_draft_journal_full', 507)
            aid, now = 'artifact_' + secrets.token_hex(16), self.clock()
            message_id = 'draft_' + digest([principal_id, request_id])[:32]
            c.execute('INSERT INTO text_artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (aid, chat_id, message_id, digest(['generated', principal_id]), fingerprint,
                 filename, sha, len(raw), raw, now, now + 7 * 86400, self.binding_id, self.generation))
            c.execute('INSERT INTO artifact_drafts VALUES(?,?,?,?)', (principal_id, request_id, fingerprint, aid))
            row = c.execute('SELECT * FROM text_artifacts WHERE artifact_id=?', (aid,)).fetchone()
            return {**self._view(row), 'replayed': False, 'untrusted_content': True}

    def info(self, chat_id, artifact_id, *, message_id=None):
        identifier(chat_id); identifier(artifact_id)
        with self.db() as c:
            row = c.execute('SELECT * FROM text_artifacts WHERE artifact_id=? AND chat_id=?',
                            (artifact_id, chat_id)).fetchone()
        if not row or (message_id is not None and row['message_id'] != message_id):
            raise Fault('artifact_not_found', 404)
        return self._view(row)

    def read(self, chat_id, artifact_id, offset=0, max_chars=8000):
        self.info(chat_id, artifact_id)
        integer(offset, 0, MAX_TEXT_BYTES); integer(max_chars, 1, 16000)
        with self.db() as c:
            row = c.execute('SELECT * FROM text_artifacts WHERE artifact_id=? AND chat_id=?',
                            (artifact_id, chat_id)).fetchone()
        if not row:
            raise Fault('artifact_not_found', 404)
        raw = bytes(row['content'])
        if hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise Fault('artifact_integrity_failed', 409)
        text = validate_text(raw)
        if offset > len(text):
            raise Fault('artifact_offset_out_of_range')
        end = min(len(text), offset + max_chars)
        return {**self._view(row), 'encoding': 'utf-8', 'offset': offset, 'text': text[offset:end],
                'next_offset': None if end == len(text) else end, 'total_chars': len(text),
                'untrusted_content': True}

    def gc(self, protected):
        if not callable(protected):
            raise Fault('artifact_gc_requires_protection_check')
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            rows = c.execute('SELECT * FROM text_artifacts WHERE expires_at<=?', (self.clock(),)).fetchall()
            deleted = 0
            for row in rows:
                # Export journals remain queryable and keep their payload available.
                exporting = c.execute('SELECT 1 FROM artifact_exports WHERE artifact_id=?', (row['artifact_id'],)).fetchone()
                generated = c.execute('SELECT 1 FROM artifact_drafts WHERE artifact_id=?', (row['artifact_id'],)).fetchone()
                if not exporting and (generated or not protected(self._view(row))):
                    c.execute('DELETE FROM text_artifacts WHERE artifact_id=?', (row['artifact_id'],))
                    deleted += 1
        return {'deleted': deleted}
