"""Private gateway spool and a physical-send journal; no secret is logged."""
from __future__ import annotations
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import time
from .binding import Binding, identifier


def js(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def private_json(path, value):
    path = Path(path)
    if path.exists() or path.is_symlink():
        raise ValueError('private_file_already_exists')
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(js(value) + '\n'); stream.flush(); os.fsync(stream.fileno())


class Spool:
    def __init__(self, path):
        self.path = Path(path)
        if self.path.is_symlink():
            raise ValueError('invalid_weixin_spool')
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.db() as c:
            c.executescript('''
              CREATE TABLE IF NOT EXISTS wx_spool (
                message_id TEXT NOT NULL,generation TEXT NOT NULL,payload TEXT NOT NULL,
                context_token TEXT NOT NULL,forwarded INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(generation,message_id));
              CREATE TABLE IF NOT EXISTS wx_sends (
                reply_id TEXT PRIMARY KEY,reply_json TEXT NOT NULL,ack_json TEXT,acked INTEGER NOT NULL DEFAULT 0);
            ''')
        self.path.chmod(0o600)

    @contextmanager
    def db(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA synchronous=FULL')
        try:
            with c:
                yield c
        finally:
            c.close()

    def enqueue(self, binding, mid, text, context_token, attachments=()):
        payload = {'channel': 'weixin', 'route': binding.route(), 'message_id': mid, 'text': text}
        if attachments:
            payload['attachments'] = attachments
        serialized = js(payload)
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            row = c.execute('SELECT payload FROM wx_spool WHERE generation=? AND message_id=?', (binding.generation, mid)).fetchone()
            if row:
                fingerprint = js({'sha256': hashlib.sha256(serialized.encode()).hexdigest()})
                if row['payload'] not in (serialized, fingerprint):
                    raise ValueError('weixin_duplicate_payload_conflict')
                return False
            if attachments:
                pending_bytes = c.execute('SELECT COALESCE(SUM(length(payload)),0) FROM wx_spool WHERE forwarded=0').fetchone()[0]
                if pending_bytes + len(serialized) > 64 * 1024 * 1024:
                    raise ValueError('weixin_media_spool_full')
            c.execute('INSERT INTO wx_spool(message_id,generation,payload,context_token) VALUES(?,?,?,?)',
                      (mid, binding.generation, serialized, context_token))
        return True

    def pending(self, generation):
        with self.db() as c:
            return [dict(r) for r in c.execute('SELECT * FROM wx_spool WHERE generation=? AND forwarded=0 ORDER BY rowid LIMIT 20', (generation,))]

    def forwarded(self, generation, mid):
        with self.db() as c:
            row = c.execute('SELECT payload FROM wx_spool WHERE generation=? AND message_id=?', (generation, mid)).fetchone()
            if row:
                payload = row['payload']
                if 'attachments' in json.loads(payload):
                    payload = js({'sha256': hashlib.sha256(payload.encode()).hexdigest()})
                c.execute('UPDATE wx_spool SET forwarded=1,payload=? WHERE generation=? AND message_id=?', (payload, generation, mid))

    def context(self, generation, mid):
        with self.db() as c:
            row = c.execute('SELECT context_token FROM wx_spool WHERE generation=? AND message_id=?', (generation, mid)).fetchone()
        return row['context_token'] if row else None

    def start(self, reply):
        journal = {key: reply[key] for key in ('reply_id', 'claim_token', 'route')}
        with self.db() as c:
            return c.execute('INSERT OR IGNORE INTO wx_sends(reply_id,reply_json) VALUES(?,?)',
                             (reply['reply_id'], js(journal))).rowcount == 1

    def result(self, rid, ack):
        with self.db() as c:
            c.execute('UPDATE wx_sends SET ack_json=? WHERE reply_id=? AND ack_json IS NULL', (js(ack), rid))

    def pending_acks(self):
        with self.db() as c:
            return [dict(r) for r in c.execute('SELECT * FROM wx_sends WHERE acked=0 ORDER BY rowid LIMIT 20')]

    def acked(self, rid):
        with self.db() as c:
            c.execute('UPDATE wx_sends SET acked=1 WHERE reply_id=?', (rid,))


def capture_pairing(path, *, adapter_id, account_id, user_id, session_id, message):
    """Capture an observed identity only. An operator must separately confirm it."""
    path = Path(path)
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 4096:
        return False
    request = json.loads(path.read_text(encoding='utf-8'))
    if (request['expires_at'] <= time.time() or request['adapter_id'] != adapter_id
            or request['account_id'] != account_id or user_id != session_id):
        return False
    if not hmac.compare_digest(hashlib.sha256(message.encode()).hexdigest(), request['message_sha256']):
        return False
    candidate = {key: identifier(value) for key, value in dict(adapter_id=adapter_id, account_id=account_id,
                  user_id=user_id, session_id=session_id).items()}
    candidate.update(request_id=request['request_id'], observed_at=int(time.time()))
    candidate['fingerprint'] = hashlib.sha256(js(candidate).encode()).hexdigest()[:24]
    destination = path.with_name('candidate.private.json')
    if destination.exists():
        return False
    private_json(destination, candidate)
    return True
