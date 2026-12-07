"""Opt-in file jobs in a separate DB. Snapshot jobs cannot retrieve file data."""
from __future__ import annotations

import json
import secrets
import time

from .common import Fault, canonical, digest, identifier
from .file_protocol import inventory, request, validate_result
from .store import Store


class FileStore(Store):
    def __init__(self, path, clock=time.time):
        super().__init__(path, clock)
        with self.db() as c:
            if 'request_json' not in {r[1] for r in c.execute('PRAGMA table_info(jobs)')}:
                c.execute('ALTER TABLE jobs ADD COLUMN request_json TEXT')
            c.execute('CREATE TABLE IF NOT EXISTS file_grants(node_id TEXT PRIMARY KEY,grants_json TEXT NOT NULL,updated_at REAL NOT NULL,paused INTEGER NOT NULL)')

    @staticmethod
    def _view(row):
        value = Store._view(row)
        value['request'] = json.loads(value.pop('request_json'))
        return value

    def _allowed(self, c, node_id, params, kind, *, ignore_pause=False):
        row = c.execute('SELECT * FROM file_grants WHERE node_id=?',(node_id,)).fetchone()
        if not row or (row['paused'] and not ignore_pause) or not 0 <= self.clock()-row['updated_at'] <= 60: return False
        return any(all(grant[key] == params[key] for key in ('root_id','grant_id','principal_id','chat_id'))
            and kind in grant['operations'] and self.clock() < params['expires_at'] <= grant['expires_at']
            for grant in json.loads(row['grants_json']))

    def _expire(self, c):
        super()._expire(c)
        # Cache expiry follows the request TTL (<=5 minutes) and grant expiry.
        c.execute("UPDATE jobs SET state='expired',result_json=NULL,result_hash=NULL WHERE deadline<=?",(self.clock(),))
        c.execute("DELETE FROM jobs WHERE deadline<?",(self.clock()-86400,))
        c.execute('DELETE FROM audit WHERE at<?',(self.clock()-86400,))

    def purge(self):
        with self.db() as c: self._expire(c)

    def announce(self, node_id, grants, paused=False):
        identifier(node_id); inventory(grants)
        if type(paused) is not bool: raise Fault('invalid_pause_state')
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE'); self._expire(c)
            c.execute('INSERT INTO file_grants VALUES(?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET '
                'grants_json=excluded.grants_json,updated_at=excluded.updated_at,paused=excluded.paused',
                (node_id,canonical(grants),self.clock(),int(paused)))
            for row in c.execute('SELECT * FROM jobs WHERE node_id=?',(node_id,)).fetchall():
                if not self._allowed(c,node_id,json.loads(row['request_json']),row['kind'],ignore_pause=True):
                    c.execute("UPDATE jobs SET state='cancelled',result_json=NULL,result_hash=NULL WHERE job_id=?",(row['job_id'],))
        return {'ok':True}

    def create_job(self, owner, node_id, idem, kind, params):
        identifier(owner); identifier(node_id); identifier(idem); request(params,kind)
        now = self.clock(); deadline = min(now+300,params['expires_at'])
        rh = digest({'node_id':node_id,'kind':kind,'request':params})
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE'); self._expire(c)
            if not self._allowed(c,node_id,params,kind): raise Fault('file_grant_not_current',403)
            old = c.execute('SELECT * FROM jobs WHERE owner=? AND idem=?',(owner,idem)).fetchone()
            if old:
                if old['request_hash'] != rh: raise Fault('idempotency_conflict',409)
                return self._view(old)
            if c.execute('SELECT COUNT(*) FROM jobs').fetchone()[0] >= 256: raise Fault('file_journal_full',507)
            if c.execute("SELECT COUNT(*) FROM jobs WHERE node_id=? AND state IN ('queued','leased')",(node_id,)).fetchone()[0] >= 8:
                raise Fault('node_queue_full',429)
            jid = 'fjob_'+secrets.token_hex(16)
            c.execute('INSERT INTO jobs(job_id,owner,idem,request_hash,node_id,kind,state,created_at,deadline,request_json) '
                'VALUES(?,?,?,?,?,?,?,?,?,?)',(jid,owner,idem,rh,node_id,kind,'queued',now,deadline,canonical(params)))
            self._audit(c,'file_job_created',jid)
            return self._view(c.execute('SELECT * FROM jobs WHERE job_id=?',(jid,)).fetchone())

    def claim(self, node_id):
        identifier(node_id)
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE'); self._expire(c)
            if c.execute("SELECT 1 FROM jobs WHERE node_id=? AND state='leased'",(node_id,)).fetchone(): return None
            for row in c.execute("SELECT * FROM jobs WHERE node_id=? AND state='queued' ORDER BY created_at,rowid",(node_id,)).fetchall():
                params = json.loads(row['request_json'])
                if not self._allowed(c,node_id,params,row['kind']):
                    c.execute("UPDATE jobs SET state='cancelled',result_json=NULL WHERE job_id=?",(row['job_id'],)); continue
                token = secrets.token_urlsafe(32); until = min(self.clock()+30,row['deadline'])
                c.execute("UPDATE jobs SET state='leased',lease_token=?,lease_until=?,attempts=attempts+1 WHERE job_id=?",(token,until,row['job_id']))
                return {'job_id':row['job_id'],'kind':row['kind'],'request':params,'lease_token':token,
                    'lease_until':until,'deadline':row['deadline']}
        return None

    def complete(self, node_id, job_id, lease_token, result):
        identifier(node_id); identifier(job_id)
        if not isinstance(lease_token,str) or not 32 <= len(lease_token) <= 128: raise Fault('invalid_lease_token')
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE'); self._expire(c)
            row = c.execute('SELECT * FROM jobs WHERE node_id=? AND job_id=?',(node_id,job_id)).fetchone()
            if not row: raise Fault('job_not_found',404)
            params = json.loads(row['request_json'])
            if not self._allowed(c,node_id,params,row['kind']): raise Fault('file_grant_not_current',403)
            validate_result(result,row['kind'],params); rh = digest(result)
            if row['state'] in ('succeeded','failed') and row['lease_token']==lease_token and row['result_hash']==rh:
                return {'ok':True,'replayed':True,'job_id':job_id}
            if row['state'] != 'leased' or row['lease_token'] != lease_token: raise Fault('lease_not_owned',409)
            if self.clock() >= min(row['lease_until'],row['deadline']): raise Fault('lease_expired',409)
            state = 'failed' if result['error'] else 'succeeded'
            c.execute('UPDATE jobs SET state=?,result_json=?,result_hash=?,completed_at=? WHERE job_id=?',
                (state,canonical(result),rh,self.clock(),job_id))
            self._audit(c,'file_job_completed',job_id)
        return {'ok':True,'replayed':False,'job_id':job_id}

    def get_job(self, owner, job_id):
        identifier(owner); identifier(job_id)
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE'); self._expire(c)
            row = c.execute('SELECT * FROM jobs WHERE owner=? AND job_id=?',(owner,job_id)).fetchone()
            allowed = row is not None and self._allowed(c,row['node_id'],json.loads(row['request_json']),row['kind'])
            result = self._view(row) if row is not None else None
        # Commit cache expiry even when authorization is denied afterwards.
        if result is None: raise Fault('job_not_found',404)
        if not allowed: raise Fault('file_grant_not_current',403)
        return result
