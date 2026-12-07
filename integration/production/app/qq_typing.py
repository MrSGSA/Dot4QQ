"""Ephemeral evidence of a reply-authorized Dot taking a fixed QQ turn."""
from __future__ import annotations

import hashlib
import secrets
import threading
import time


class TurnTyping:
    def __init__(self, db, *, chat_id, sender_id, resource, clock=time.time):
        self.db, self.chat_id, self.sender_id = db, chat_id, sender_id
        self.resource, self.clock = resource, clock
        self.guard = threading.RLock()
        self.current = None

    def prepared(self, chat_id, turn_id, principal, bearer):
        if chat_id != self.chat_id or principal != 'oauth:owner' or not isinstance(bearer, str) or not bearer:
            return
        token_hash = hashlib.sha256(bearer.encode()).hexdigest()
        with self.guard:
            if self.current and self.current['turn_id'] == turn_id and self.current['token_hash'] == token_hash:
                return
            self.current = {'turn_id': turn_id, 'token_hash': token_hash,
                'activity_id': 'typing_' + secrets.token_hex(16)}

    def snapshot(self):
        idle = {'enabled': True, 'chat_id': self.chat_id, 'active': False,
            'activity_id': None, 'valid_for_seconds': 0}
        with self.guard:
            current = self.current
        if current is None:
            return idle
        now = self.clock()
        with self.db.connect() as connection:
            turn = connection.execute("SELECT expires_at FROM q4_turns WHERE id=? AND chat_id=? "
                "AND principal='oauth:owner' AND state='open' AND expires_at>?",
                (current['turn_id'], self.chat_id, now)).fetchone()
            grant = connection.execute('SELECT scopes,resource,expires_at FROM oauth_access WHERE digest=?',
                (current['token_hash'],)).fetchone()
            source = connection.execute('SELECT COUNT(*),COALESCE(SUM(i.chat_id=? AND i.sender_id=?),0) '
                'FROM q4_turn_items t JOIN incoming i ON i.id=t.incoming_id WHERE t.turn_id=?',
                (self.chat_id, self.sender_id, current['turn_id'])).fetchone()
        if (turn is None or grant is None or grant['resource'] != self.resource or grant['expires_at'] <= now
                or not {'qq:read', 'qq:reply'}.issubset(grant['scopes'].split())
                or not source[0] or source[0] != source[1]):
            with self.guard:
                if self.current is current:
                    self.current = None
            return idle
        return {**idle, 'active': True, 'activity_id': current['activity_id'],
            'valid_for_seconds': min(10, turn['expires_at'] - now, grant['expires_at'] - now)}
