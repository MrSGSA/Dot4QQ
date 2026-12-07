from __future__ import annotations

import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from .common import Fault, canonical, digest, identifier, integer, validate_snapshot


class Store:
    """Separate development DB. Never opens the existing QQ bridge database.

    All jobs are read-only snapshots. Expired leases may safely retry only this
    operation. Side-effecting tasks require a different recovery policy.
    """
    def __init__(self, path: str | Path, clock=time.time):
        self.path, self.clock = Path(path), clock
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.db() as c:
            c.executescript('''
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS nodes(
                node_id TEXT PRIMARY KEY, boot_id TEXT NOT NULL,
                agent_version TEXT NOT NULL, last_seen REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS jobs(
                job_id TEXT PRIMARY KEY, owner TEXT NOT NULL, idem TEXT NOT NULL,
                request_hash TEXT NOT NULL, node_id TEXT NOT NULL,
                kind TEXT NOT NULL, state TEXT NOT NULL, created_at REAL NOT NULL,
                deadline REAL NOT NULL, lease_until REAL, lease_token TEXT,
                attempts INTEGER NOT NULL DEFAULT 0, result_json TEXT,
                result_hash TEXT, completed_at REAL, UNIQUE(owner, idem));
            CREATE INDEX IF NOT EXISTS jobs_node_state ON jobs(node_id,state,created_at);
            CREATE TABLE IF NOT EXISTS outbox(
                event_key TEXT PRIMARY KEY, job_id TEXT NOT NULL,
                event_type TEXT NOT NULL, created_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS audit(
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                at REAL NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL);
            ''')
            if 'paused' not in {r[1] for r in c.execute('PRAGMA table_info(nodes)')}:
                c.execute('ALTER TABLE nodes ADD COLUMN paused INTEGER NOT NULL DEFAULT 0')
        self.path.chmod(0o600)

    @contextmanager
    def db(self):
        c = sqlite3.connect(self.path, timeout=5)
        c.row_factory = sqlite3.Row
        c.execute('PRAGMA busy_timeout=5000')
        try:
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    def _audit(self, c, action, subject):
        c.execute('INSERT INTO audit(at,action,subject) VALUES(?,?,?)', (self.clock(), action, subject))

    def heartbeat(self, node_id: str, boot_id: str, version: str, paused: bool = False) -> dict:
        identifier(node_id); identifier(boot_id); identifier(version)
        if type(paused) is not bool: raise Fault('invalid_pause_state')
        with self.db() as c:
            c.execute('INSERT INTO nodes(node_id,boot_id,agent_version,last_seen,paused) VALUES(?,?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET '
                      'boot_id=excluded.boot_id,agent_version=excluded.agent_version,last_seen=excluded.last_seen,paused=excluded.paused',
                      (node_id, boot_id, version, self.clock(), int(paused)))
        return {'ok': True, 'received_at': self.clock()}

    def nodes(self, allowed_ids: set[str]) -> list[dict]:
        now = self.clock()
        with self.db() as c:
            rows = {r['node_id']: dict(r) for r in c.execute('SELECT * FROM nodes')}
        result = []
        for nid in sorted(allowed_ids):
            r = rows.get(nid, {'node_id': nid, 'boot_id': None, 'agent_version': None, 'last_seen': None})
            r['paused'] = bool(r.get('paused', False))
            r['online'] = r['last_seen'] is not None and 0 <= now-r['last_seen'] <= 60
            r['available'] = r['online'] and not r['paused']
            result.append(r)
        return result

    @staticmethod
    def _view(r):
        d = dict(r)
        for key in ('lease_token', 'request_hash', 'result_hash', 'idem', 'owner'):
            d.pop(key, None)
        raw = d.pop('result_json', None)
        d['result'] = json.loads(raw) if raw is not None else None
        return d

    def _expire(self, c):
        now = self.clock()
        c.execute("UPDATE jobs SET state='expired' WHERE state IN ('queued','leased') AND deadline<=?", (now,))
        c.execute("UPDATE jobs SET state='failed' WHERE state='leased' AND lease_until<=? AND attempts>=3", (now,))
        c.execute("UPDATE jobs SET state='queued',lease_token=NULL,lease_until=NULL "
                  "WHERE state='leased' AND lease_until<=? AND attempts<3", (now,))

    def create_job(self, owner: str, node_id: str, idem: str, kind: str, ttl: int = 300) -> dict:
        identifier(owner); identifier(node_id); identifier(idem); integer(ttl, 30, 900)
        if kind != 'system.snapshot':
            raise Fault('capability_not_allowed', 403)
        request_hash = digest({'node_id': node_id, 'kind': kind, 'ttl_seconds': ttl})
        now = self.clock()
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            self._expire(c)
            old = c.execute('SELECT * FROM jobs WHERE owner=? AND idem=?', (owner, idem)).fetchone()
            if old:
                if old['request_hash'] != request_hash:
                    raise Fault('idempotency_conflict', 409)
                return self._view(old)
            node = c.execute('SELECT paused FROM nodes WHERE node_id=?', (node_id,)).fetchone()
            if node and node['paused']: raise Fault('node_paused', 409)
            if c.execute('SELECT COUNT(*) FROM jobs').fetchone()[0] >= 4096:
                raise Fault('connect_journal_full', 507)
            count = c.execute("SELECT COUNT(*) FROM jobs WHERE node_id=? AND state IN ('queued','leased')", (node_id,)).fetchone()[0]
            if count >= 8:
                raise Fault('node_queue_full', 429)
            jid = 'job_' + secrets.token_hex(16)
            c.execute('INSERT INTO jobs(job_id,owner,idem,request_hash,node_id,kind,state,created_at,deadline) '
                      'VALUES(?,?,?,?,?,?,?,?,?)',
                      (jid, owner, idem, request_hash, node_id, kind, 'queued', now, now+ttl))
            self._audit(c, 'job_created', jid)
            return self._view(c.execute('SELECT * FROM jobs WHERE job_id=?', (jid,)).fetchone())

    def claim(self, node_id: str) -> dict | None:
        identifier(node_id)
        now = self.clock()
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            self._expire(c)
            node = c.execute('SELECT paused FROM nodes WHERE node_id=?', (node_id,)).fetchone()
            if node and node['paused']: return None
            # One live lease per node: repeated requests do not dispatch a second job.
            if c.execute("SELECT 1 FROM jobs WHERE node_id=? AND state='leased'", (node_id,)).fetchone():
                return None
            r = c.execute("SELECT * FROM jobs WHERE node_id=? AND state='queued' ORDER BY created_at,rowid LIMIT 1", (node_id,)).fetchone()
            if not r:
                return None
            token = secrets.token_urlsafe(32)
            until = min(now+30, r['deadline'])
            c.execute("UPDATE jobs SET state='leased',lease_token=?,lease_until=?,attempts=attempts+1 WHERE job_id=?",
                      (token, until, r['job_id']))
            self._audit(c, 'job_claimed', r['job_id'])
            return {'job_id': r['job_id'], 'kind': r['kind'], 'lease_token': token,
                    'lease_until': until, 'deadline': r['deadline']}

    def complete(self, node_id: str, job_id: str, lease_token: str, result: dict) -> dict:
        identifier(node_id); identifier(job_id)
        if not isinstance(lease_token, str) or not 32 <= len(lease_token) <= 128:
            raise Fault('invalid_lease_token')
        validate_snapshot(result)
        rh = digest(result)
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            r = c.execute('SELECT * FROM jobs WHERE job_id=?', (job_id,)).fetchone()
            if not r or r['node_id'] != node_id:
                raise Fault('job_not_found', 404)
            if r['state'] == 'succeeded':
                if r['lease_token'] == lease_token and r['result_hash'] == rh:
                    return {'ok': True, 'replayed': True, 'job_id': job_id}
                raise Fault('result_conflict', 409)
            if r['state'] != 'leased' or r['lease_token'] != lease_token:
                raise Fault('lease_not_owned', 409)
            if self.clock() >= min(r['lease_until'], r['deadline']):
                raise Fault('lease_expired', 409)
            c.execute("UPDATE jobs SET state='succeeded',result_json=?,result_hash=?,completed_at=? WHERE job_id=?",
                      (canonical(result), rh, self.clock(), job_id))
            c.execute('INSERT OR IGNORE INTO outbox VALUES(?,?,?,?)',
                      ('completed:'+job_id, job_id, 'job.completed', self.clock()))
            self._audit(c, 'job_completed', job_id)
            return {'ok': True, 'replayed': False, 'job_id': job_id}

    def get_job(self, owner: str, job_id: str) -> dict:
        identifier(owner); identifier(job_id)
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            self._expire(c)
            r = c.execute('SELECT * FROM jobs WHERE job_id=? AND owner=?', (job_id, owner)).fetchone()
            if not r:
                raise Fault('job_not_found', 404)
            return self._view(r)

    def cancel(self, owner: str, job_id: str) -> dict:
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            self._expire(c)
            r = c.execute('SELECT * FROM jobs WHERE owner=? AND job_id=?', (owner, job_id)).fetchone()
            if not r:
                raise Fault('job_not_found', 404)
            if r['state'] in ('queued', 'leased'):
                c.execute("UPDATE jobs SET state='cancelled' WHERE job_id=?", (job_id,))
                self._audit(c, 'job_cancelled', job_id)
            return self._view(c.execute('SELECT * FROM jobs WHERE job_id=?', (job_id,)).fetchone())
