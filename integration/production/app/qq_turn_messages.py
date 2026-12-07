"""Additional replies within an owner turn; the original final outbox stays intact.

No synthetic inbox rows, background task runner or automatic progress text.
The existing bridge worker/journal transports these messages using the same
claim/ack contract. Accepted messages survive commit; a final reply waits for
earlier messages. A lost send is reviewed, never sent again.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time

from .qq_chat import js, plain

TURN_TOOLS = frozenset({'send_qq_turn_message', 'renew_qq_turn'})
MAX_TURN_SECONDS = 1800
MAX_MESSAGES = 64


class TurnMessages:
    def __init__(self, chat, cfg, *, clock=time.time):
        self.chat, self.db, self.cfg, self.clock = chat, chat.db, cfg, clock
        flag = os.getenv('DOT4QQ_TURN_MESSAGES_ENABLED', '0')
        if flag not in ('0', '1'):
            raise ValueError('DOT4QQ_TURN_MESSAGES_ENABLED must be 0 or 1')
        self.enabled = flag == '1'
        self.chat_id = os.getenv('DOT4QQ_QQ_CHAT_ID', '')
        self.owner_id = os.getenv('DOT4QQ_QQ_OWNER_ID', '')
        if self.enabled:
            from .qq_bridge import BridgeOptions
            if not BridgeOptions.load(cfg).enabled or not cfg.oauth_base_url:
                raise ValueError('Turn messages require the private OAuth bridge')
        with self.db.connect() as c:
            c.executescript('''
                CREATE TABLE IF NOT EXISTS q4_turn_messages (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    reply_id TEXT NOT NULL UNIQUE,
                    turn_id TEXT NOT NULL REFERENCES q4_turns(id),
                    chat_id TEXT NOT NULL, source_id TEXT NOT NULL REFERENCES incoming(id),
                    request_id TEXT NOT NULL, request_hash TEXT NOT NULL,
                    kind TEXT NOT NULL, text TEXT NOT NULL, segments TEXT NOT NULL, quote_id TEXT,
                    created_at REAL NOT NULL, expires_at REAL NOT NULL,
                    state TEXT NOT NULL, token_hash TEXT NOT NULL,
                    claim_hash TEXT, claimed_at REAL, ack_hash TEXT, acked_at REAL, qq_message_id TEXT,
                    UNIQUE(turn_id,request_id));
                CREATE INDEX IF NOT EXISTS q4_turn_messages_order ON q4_turn_messages(chat_id,state,seq);
                CREATE TABLE IF NOT EXISTS q4_turn_renewals (
                    turn_id TEXT NOT NULL REFERENCES q4_turns(id), request_id TEXT NOT NULL,
                    request_hash TEXT NOT NULL, result TEXT NOT NULL,
                    PRIMARY KEY(turn_id,request_id));
            ''')

    def _grant(self, c, token_hash, *, required=('qq:reply',)):
        row = c.execute('SELECT scopes,resource,expires_at FROM oauth_access WHERE digest=?',
                        (token_hash,)).fetchone()
        if (row is None or row['expires_at'] <= self.clock()
                or row['resource'] != self.cfg.oauth_base_url + '/mcp'
                or not set(required).issubset(row['scopes'].split())):
            raise ValueError('turn_message_oauth_grant_required')
        return row

    def _authorize(self, c, arg, principal, bearer, *, live=True):
        if not self.enabled:
            raise ValueError('turn_messages_disabled')
        if principal != 'oauth:owner' or arg.chat_id != self.chat_id or not bearer:
            raise ValueError('turn_message_owner_oauth_required')
        token_hash = hashlib.sha256(bearer.encode()).hexdigest()
        grant = self._grant(c, token_hash)
        turn = c.execute('SELECT * FROM q4_turns WHERE id=? AND chat_id=? AND principal=?',
                         (arg.turn_id, arg.chat_id, principal)).fetchone()
        if turn is None:
            raise ValueError('turn_message_turn_not_found')
        if live and (turn['state'] != 'open' or turn['expires_at'] <= self.clock()):
            raise ValueError('turn_message_active_turn_required')
        sources = c.execute('''SELECT i.* FROM q4_turn_items x JOIN incoming i ON i.id=x.incoming_id
            WHERE x.turn_id=? ORDER BY i.received_at,i.rowid''', (arg.turn_id,)).fetchall()
        if not sources or any(r['chat_id'] != self.chat_id or r['sender_id'] != self.owner_id for r in sources):
            raise ValueError('turn_message_owner_source_required')
        return turn, sources[-1], token_hash, grant

    @staticmethod
    def _view(row, *, replayed=False):
        state = row['state']
        return {k: row[k] for k in ('reply_id', 'turn_id', 'request_id', 'kind', 'created_at', 'expires_at',
                'qq_message_id')} | {'state': state, 'replayed': replayed,
                'delivery_confirmed': state == 'sent', 'requires_review': state == 'needs_review'}

    def send(self, arg, principal, bearer):
        fingerprint = hashlib.sha256(js(arg.model_dump()).encode()).hexdigest()
        with self.chat.turn_guard, self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            turn, source, token_hash, grant = self._authorize(c, arg, principal, bearer, live=False)
            old = c.execute('SELECT * FROM q4_turn_messages WHERE turn_id=? AND request_id=?',
                            (arg.turn_id, arg.request_id)).fetchone()
            if old:
                if old['request_hash'] != fingerprint:
                    raise ValueError('turn_message_request_conflict')
                return self._view(old, replayed=True)
            self._authorize(c, arg, principal, bearer)
            now = self.clock()
            if c.execute('SELECT COUNT(*) FROM q4_turn_messages WHERE turn_id=?', (arg.turn_id,)).fetchone()[0] >= MAX_MESSAGES:
                raise ValueError('turn_message_turn_limit')
            if c.execute('SELECT COUNT(*) FROM q4_turn_messages').fetchone()[0] >= 16384:
                raise ValueError('turn_message_journal_full')
            if c.execute("SELECT COUNT(*) FROM q4_turn_messages WHERE chat_id=? AND state IN ('queued','sending')",
                         (arg.chat_id,)).fetchone()[0] >= 32:
                raise ValueError('turn_message_queue_full')
            segments = self.chat._validate_output(c, arg.chat_id, arg.segments, arg.quote_message_id)
            # A new request ID must not replay identical progress or partial answers.
            if c.execute('SELECT 1 FROM q4_turn_messages WHERE turn_id=? AND segments=? AND COALESCE(quote_id,\'\')=?',
                         (arg.turn_id, js(segments), arg.quote_message_id or '')).fetchone():
                raise ValueError('turn_message_duplicate_content')
            rid = 'update_' + secrets.token_hex(16)
            c.execute('''INSERT INTO q4_turn_messages(reply_id,turn_id,chat_id,source_id,request_id,request_hash,
                kind,text,segments,quote_id,created_at,expires_at,state,token_hash)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (rid, arg.turn_id, arg.chat_id, source['id'], arg.request_id, fingerprint, arg.kind, plain(segments),
                 js(segments), arg.quote_message_id, now, min(now + 300, grant['expires_at']), 'queued', token_hash))
            row = c.execute('SELECT * FROM q4_turn_messages WHERE reply_id=?', (rid,)).fetchone()
        self.chat.emit('turn_message_queued', rid, turn_id=arg.turn_id, kind=arg.kind)
        self.chat.notify(self.chat.outgoing)
        return self._view(row)

    def renew(self, arg, principal, bearer):
        fingerprint = hashlib.sha256(js(arg.model_dump()).encode()).hexdigest()
        with self.chat.turn_guard, self.db.connect() as c:
            c.execute('BEGIN IMMEDIATE')
            turn, _, _, grant = self._authorize(c, arg, principal, bearer, live=False)
            old = c.execute('SELECT * FROM q4_turn_renewals WHERE turn_id=? AND request_id=?',
                            (arg.turn_id, arg.request_id)).fetchone()
            if old:
                if old['request_hash'] != fingerprint:
                    raise ValueError('turn_renewal_request_conflict')
                return json.loads(old['result']) | {'replayed': True}
            self._authorize(c, arg, principal, bearer)
            if c.execute('SELECT COUNT(*) FROM q4_turn_renewals WHERE turn_id=?', (arg.turn_id,)).fetchone()[0] >= 32:
                raise ValueError('turn_renewal_limit')
            hard_limit = min(turn['prepared_at'] + MAX_TURN_SECONDS, grant['expires_at'])
            expiry = min(max(turn['expires_at'], self.clock() + arg.lease_seconds), hard_limit)
            if expiry <= self.clock():
                raise ValueError('turn_renewal_deadline_reached')
            c.execute('UPDATE q4_turns SET expires_at=? WHERE id=?', (expiry, arg.turn_id))
            snapshot = json.loads(turn['snapshot'])
            snapshot['lease_expires_at'] = expiry
            c.execute('UPDATE q4_turns SET snapshot=? WHERE id=?', (js(snapshot), arg.turn_id))
            result = {'turn_id': arg.turn_id, 'lease_expires_at': expiry, 'hard_deadline': hard_limit,
                      'replayed': False, 'background_continuation': False}
            c.execute('INSERT INTO q4_turn_renewals VALUES(?,?,?,?)',
                      (arg.turn_id, arg.request_id, fingerprint, js(result)))
            return result

    def expire_pending(self, c):
        """Never reclaim a sending row. A late ACK can resolve its review state."""
        now = self.clock()
        c.execute("UPDATE q4_turn_messages SET state='needs_review' WHERE state='sending' AND claimed_at<=?",
                  (now - 90,))
        for row in c.execute("SELECT m.*,t.state AS turn_state,t.expires_at AS turn_expiry FROM q4_turn_messages m "
                             "JOIN q4_turns t ON t.id=m.turn_id WHERE m.state='queued'").fetchall():
            try:
                self._grant(c, row['token_hash'])
                valid = (row['expires_at'] > now and row['turn_state'] in ('open', 'committed')
                         and (row['turn_state'] != 'open' or row['turn_expiry'] > now))
            except ValueError:
                valid = False
            if not valid:
                c.execute("UPDATE q4_turn_messages SET state='expired' WHERE reply_id=?", (row['reply_id'],))

    def claim(self, c, *, before=None):
        if not self.enabled:
            return None
        self.expire_pending(c)
        # The same turn has one ordered stream. Final replies also wait on it.
        row = c.execute('''SELECT m.*,i.message_id FROM q4_turn_messages m JOIN incoming i ON i.id=m.source_id
            WHERE m.chat_id=? AND i.sender_id=? AND m.state='queued' AND m.created_at<=?
            AND NOT EXISTS(SELECT 1 FROM q4_turn_messages p WHERE p.turn_id=m.turn_id AND p.seq<m.seq
                           AND p.state IN ('queued','sending'))
            ORDER BY m.seq LIMIT 1''', (self.chat_id, self.owner_id, before if before is not None else float('inf'))).fetchone()
        if row is None:
            return None
        # Rate limit dispatch, allowing several genuine updates to queue together.
        if c.execute('SELECT 1 FROM q4_turn_messages WHERE chat_id=? AND claimed_at>?',
                     (self.chat_id, self.clock() - 1)).fetchone():
            return None
        token = secrets.token_urlsafe(32)
        c.execute("UPDATE q4_turn_messages SET state='sending',claim_hash=?,claimed_at=? WHERE reply_id=?",
                  (hashlib.sha256(token.encode()).hexdigest(), self.clock(), row['reply_id']))
        return {'reply_id': row['reply_id'], 'message_id': row['message_id'], 'chat_id': row['chat_id'],
                'text': row['text'], 'segments': json.loads(row['segments']),
                'quote_message_id': row['quote_id'], 'claim_token': token}

    def ack(self, c, msg):
        row = c.execute('SELECT * FROM q4_turn_messages WHERE reply_id=? AND chat_id=?',
                        (msg.reply_id, self.chat_id)).fetchone()
        if row is None:
            return None
        if not row['claim_hash'] or not hmac.compare_digest(row['claim_hash'], hashlib.sha256(msg.claim_token.encode()).hexdigest()):
            raise ValueError('turn_message_claim_denied')
        if msg.delivered and (not msg.qq_message_id or re.fullmatch(r'-?[0-9]{1,32}', msg.qq_message_id) is None
                              or int(msg.qq_message_id) == 0):
            raise ValueError('turn_message_native_id_required')
        if not msg.delivered and msg.qq_message_id is not None:
            raise ValueError('turn_message_invalid_ack')
        fingerprint = hashlib.sha256(js({'delivered': msg.delivered, 'id': msg.qq_message_id}).encode()).hexdigest()
        if row['ack_hash']:
            if row['ack_hash'] != fingerprint:
                raise ValueError('turn_message_ack_conflict')
            return {'ok': True, 'state': row['state'], 'replayed': True}
        if row['state'] not in ('sending', 'needs_review'):
            raise ValueError('turn_message_not_sending')
        state = 'sent' if msg.delivered else 'needs_review'
        c.execute('UPDATE q4_turn_messages SET state=?,acked_at=?,ack_hash=?,qq_message_id=? WHERE reply_id=?',
                  (state, self.clock(), fingerprint, msg.qq_message_id, msg.reply_id))
        if msg.delivered:
            c.execute('INSERT OR IGNORE INTO q4_native_cache VALUES(?,?,?,?,?,?)',
                      (self.chat_id, msg.qq_message_id, 'assistant', row['text'], row['segments'],
                       time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(row['created_at']))))
        return {'ok': True, 'state': state, 'replayed': False}

    def status(self, c, turn_id):
        rows = c.execute('SELECT * FROM q4_turn_messages WHERE turn_id=? ORDER BY seq LIMIT ?',
                         (turn_id, MAX_MESSAGES)).fetchall()
        result = []
        for row in rows:
            view = self._view(row)
            if row['state'] == 'queued' and row['expires_at'] <= self.clock():
                view['state'] = 'expired'
            if row['state'] == 'sending' and row['claimed_at'] + 90 <= self.clock():
                view.update(state='needs_review', requires_review=True)
            result.append(view)
        return result
