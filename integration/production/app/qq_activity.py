"""Explicit original-Dot activity notes, distinct from verified execution receipts."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time

from dot4qq_connect.common import Fault, canonical, fields, identifier
from .qq_ssh_tasks import tool

READ = 'activity.journal.read'
WRITE = 'activity.journal.write'
CATEGORIES = ('research', 'math', 'documents', 'computer', 'other')
OUTCOMES = ('started', 'progress', 'completed', 'failed', 'cancelled')
TOOLS = [
    tool('record_qq_activity', 'Original Dot records a short factual action note tied to this real owner QQ turn or managed job. '
         'Notes are reported by Dot, not independent proof of completion or delivery. Daily Qzone digest uses category counts, '
         'not note bodies. Do not include credentials, chat quotations, file content or signed URLs.',
         {'request_id': {'type': 'string', 'minLength': 1, 'maxLength': 80},
          'turn_id': {'type': 'string', 'maxLength': 100}, 'job_id': {'type': 'string', 'maxLength': 80},
          'category': {'type': 'string', 'enum': list(CATEGORIES)},
          'outcome': {'type': 'string', 'enum': list(OUTCOMES)},
          'summary': {'type': 'string', 'minLength': 1, 'maxLength': 200}},
         ['request_id', 'category', 'outcome', 'summary'], ['qq:read', 'qq:reply', WRITE], False),
    tool('list_qq_activity', 'Read this owner chat original-Dot action notes, newest first. '
         'Reported notes are not verified receipts; sensitive source bodies are never fetched.',
         {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 20},
          'before_note_id': {'type': 'string', 'pattern': '^activity_[a-f0-9]{32}$'}}, [], ['qq:read', READ]),
]
TOOL_MAP = {item['name']: item for item in TOOLS}


class Activity:
    def __init__(self, tasks):
        self.tasks, self.db = tasks, tasks.db
        self.enabled = os.getenv('DOT4QQ_ACTIVITY_JOURNAL_ENABLED', '0') == '1'
        self.scopes = frozenset({READ, WRITE}) if self.enabled else frozenset()
        with self.db.connect() as c:
            c.execute('''CREATE TABLE IF NOT EXISTS q4_activity_notes(
                note_id TEXT PRIMARY KEY,principal TEXT NOT NULL,chat_id TEXT NOT NULL,
                source_id TEXT NOT NULL REFERENCES incoming(id),job_id TEXT,request_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,category TEXT NOT NULL,outcome TEXT NOT NULL,
                summary TEXT NOT NULL,created_at REAL NOT NULL,UNIQUE(principal,chat_id,request_id))''')

    def tools(self, principal):
        import copy
        return copy.deepcopy(TOOLS) if self.enabled and principal == 'oauth:owner' else []

    @staticmethod
    def view(row):
        return {key: row[key] for key in ('note_id', 'job_id', 'category', 'outcome', 'summary', 'created_at')} | {
            'origin': 'original_Dot_report', 'independent_execution_or_delivery_proof': False,
            'daily_journal_body_included': False}

    def call(self, name, args, principal, scopes, bearer):
        if not self.enabled or principal != 'oauth:owner':
            raise Fault('activity_journal_disabled', 403)
        definition = TOOL_MAP[name]
        schema = definition['inputSchema']
        fields(args, set(schema['required']), set(schema['properties']) - set(schema['required']))
        required = definition['securitySchemes'][0]['scopes']
        if not set(required) <= set(scopes):
            raise Fault('activity_journal_scope_required', 403)
        if args['chat_id'] != os.getenv('DOT4QQ_QQ_CHAT_ID'):
            raise Fault('activity_journal_chat_denied', 403)
        with self.db.connect() as c:
            if name == 'list_qq_activity':
                limit = args.get('limit', 20)
                if type(limit) is not int or not 1 <= limit <= 20:
                    raise Fault('activity_journal_pagination_invalid')
                where = 'n.principal=? AND n.chat_id=? AND i.sender_id=?'
                values = [principal, args['chat_id'], os.getenv('DOT4QQ_QQ_OWNER_ID', '')]
                if 'before_note_id' in args:
                    identifier(args['before_note_id'])
                    previous = c.execute('SELECT * FROM q4_activity_notes WHERE note_id=? AND principal=? AND chat_id=?',
                                         (args['before_note_id'], principal, args['chat_id'])).fetchone()
                    if previous is None:
                        raise Fault('activity_note_not_found', 404)
                    where += ' AND (n.created_at<? OR (n.created_at=? AND n.note_id<?))'
                    values += [previous['created_at'], previous['created_at'], previous['note_id']]
                rows = c.execute('SELECT n.* FROM q4_activity_notes n JOIN incoming i ON i.id=n.source_id WHERE '
                                 + where + ' ORDER BY n.created_at DESC,n.note_id DESC LIMIT ?', [*values, limit+1]).fetchall()
                return {'notes': [self.view(row) for row in rows[:limit]],
                        'next_before_note_id': rows[limit-1]['note_id'] if len(rows)>limit else None}
            identifier(args['request_id'])
            if (args['category'] not in CATEGORIES or args['outcome'] not in OUTCOMES
                    or not isinstance(args['summary'], str) or not 1 <= len(args['summary'].strip()) <= 200
                    or any(ord(char)<32 for char in args['summary'])
                    or re.search(r'(?i)bearer\s|sk-[a-z0-9_-]{12}|-----BEGIN|[?&](?:sig|token|key)=', args['summary'])
                    or ('turn_id' in args) == ('job_id' in args)):
                raise Fault('activity_note_invalid')
            fingerprint = hashlib.sha256(canonical(args).encode()).hexdigest()
            c.execute('BEGIN IMMEDIATE')
            self.tasks.grant(c, hashlib.sha256((bearer or '').encode()).hexdigest(), required)
            old = c.execute('SELECT * FROM q4_activity_notes WHERE principal=? AND chat_id=? AND request_id=?',
                            (principal, args['chat_id'], args['request_id'])).fetchone()
            if old:
                if old['fingerprint'] != fingerprint:
                    raise Fault('activity_note_request_conflict', 409)
                return self.view(old) | {'replayed': True}
            if 'job_id' in args:
                job = self.tasks.job(c, principal, args['chat_id'], args['job_id'])
                auth = self.tasks.authorize(principal, scopes, args['chat_id'])
                self.tasks.target(auth, args['chat_id'], job['device_id'], 'tasks.read', job['workspace_id'])
                source = job['source_id']
            else:
                source = self.tasks.source(c, args, principal)
            owner = c.execute('SELECT sender_id,chat_id FROM incoming WHERE id=?', (source,)).fetchone()
            if owner is None or owner['sender_id'] != os.getenv('DOT4QQ_QQ_OWNER_ID', '') or owner['chat_id'] != args['chat_id']:
                raise Fault('activity_journal_source_denied', 403)
            if c.execute('SELECT COUNT(*) FROM q4_activity_notes').fetchone()[0] >= 8192:
                raise Fault('activity_journal_full', 507)
            import secrets
            note = 'activity_' + secrets.token_hex(16)
            c.execute('INSERT INTO q4_activity_notes VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                      (note, principal, args['chat_id'], source, args.get('job_id'), args['request_id'], fingerprint,
                       args['category'], args['outcome'], args['summary'].strip(), time.time()))
            return self.view(c.execute('SELECT * FROM q4_activity_notes WHERE note_id=?', (note,)).fetchone()) | {'replayed': False}
