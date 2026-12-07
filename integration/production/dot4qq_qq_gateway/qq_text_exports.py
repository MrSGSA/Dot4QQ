"""Fixed-owner text-file sender, with a durable journal before any QQ send.

send_private_msg returns a native message_id for the file branch. The installed
the OneBot endpoint upload_private_file instead sends but returns only file_id; do not use
it as a delivery receipt. Never replay an ambiguous native send.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import os
import re
import time

from .qq_text_files import MAX_TEXT_BYTES, text_file_supported
from .qq_wire import native_id


class TextOutputWorker:
    route = '/bridge/artifacts/exports'
    journal_table = 'q4_file_send_journal'

    def __init__(self, bridge):
        self.bridge = bridge
        self.guard = asyncio.Lock()
        with bridge._db() as c:
            c.execute(f'''CREATE TABLE IF NOT EXISTS {self.journal_table}(
                export_id TEXT PRIMARY KEY, claim_token TEXT NOT NULL,
                started_at REAL NOT NULL, ack_json TEXT, acked INTEGER NOT NULL DEFAULT 0)''')

    def validate_binding(self, item, payload):
        bridge = self.bridge
        eid = item.get('export_id')
        if not isinstance(eid, str) or not re.fullmatch(r'export_[0-9a-f]{32}', eid):
            raise ValueError('invalid_export_id')
        token = item.get('claim_token')
        if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}', token):
            raise ValueError('invalid_export_claim')
        binding = os.getenv('DOT4QQ_ARTIFACT_BINDING_ID') or ('qqbot_' + hashlib.sha256(bridge.qq_bot.encode()).hexdigest()[:16])
        generation = int(os.getenv('DOT4QQ_ARTIFACT_BINDING_GENERATION', '1'))
        for value in (item, payload):
            if (value.get('export_id') != eid or value.get('chat_id') != bridge.chat_id
                    or value.get('binding_id') != binding or value.get('binding_generation') != generation):
                raise ValueError('export_binding_mismatch')

    def validate(self, item, payload):
        self.validate_binding(item, payload)
        filename = payload.get('filename')
        if (not isinstance(filename, str) or not 1 <= len(filename) <= 120
                or any(c in '/\\:' or ord(c) < 32 or ord(c) == 127 for c in filename)
                or filename.endswith((' ', '.')) or not text_file_supported(filename)):
            raise ValueError('invalid_export_filename')
        encoded = payload.get('content_base64')
        if not isinstance(encoded, str) or len(encoded) > ((MAX_TEXT_BYTES + 2) // 3) * 4:
            raise ValueError('invalid_export_payload')
        try: raw = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc: raise ValueError('invalid_export_payload') from exc
        if (not 1 <= len(raw) <= MAX_TEXT_BYTES or type(payload.get('bytes')) is not int
                or len(raw) != payload['bytes'] or hashlib.sha256(raw).hexdigest() != payload.get('sha256')):
            raise ValueError('export_integrity_failed')
        try: text = raw.decode('utf-8-sig')
        except UnicodeError as exc: raise ValueError('invalid_export_text') from exc
        if (raw.startswith((b'MZ', b'\x7fELF', b'%PDF-', b'PK\x03\x04', b'\x89PNG', b'\xff\xd8', b'GIF8'))
                or any((ord(c) < 32 and c not in '\r\n\t') or ord(c) == 127 for c in text)):
            raise ValueError('invalid_export_text')
        return filename, base64.b64encode(raw).decode('ascii')

    def segments(self, filename, encoded):
        return [{'type': 'file', 'data': {'file': 'base64://' + encoded, 'name': filename}}]

    async def retry_acks(self, session):
        bridge = self.bridge
        with bridge._db() as c:
            rows = c.execute(f'SELECT * FROM {self.journal_table} WHERE acked=0 ORDER BY started_at').fetchall()
        for row in rows:
            ack = json.loads(row['ack_json']) if row['ack_json'] else {
                'export_id': row['export_id'], 'claim_token': row['claim_token'],
                'delivered': False, 'qq_message_id': None}
            if not row['ack_json']:
                with bridge._db() as c:
                    c.execute(f'UPDATE {self.journal_table} SET ack_json=? WHERE export_id=?',
                              (json.dumps(ack), row['export_id']))
            result = await bridge._json(session, 'POST', self.route + '/ack', ack)
            if result.get('ok'):
                with bridge._db() as c:
                    c.execute(f'UPDATE {self.journal_table} SET acked=1 WHERE export_id=?', (row['export_id'],))

    async def flush(self, session):
        bridge = self.bridge
        async with self.guard:
            await self.retry_acks(session)
            bot = await bridge._bot()
            if bot is None: return
            result = await bridge._json(session, 'POST', self.route + '/claim', {})
            item = result.get('export')
            if item is None: return
            request = {'export_id': item.get('export_id'), 'claim_token': item.get('claim_token')}
            payload = await bridge._json(session, 'POST', self.route + '/payload', request)
            filename, encoded = self.validate(item, payload)
            with bridge._db() as c:
                if c.execute(f'SELECT 1 FROM {self.journal_table} WHERE export_id=?', (item['export_id'],)).fetchone(): return
                c.execute(f'INSERT INTO {self.journal_table}(export_id,claim_token,started_at) VALUES(?,?,?)',
                          (item['export_id'], item['claim_token'], time.time()))
            # If this response is lost, the journal remains uncertain. Recovery
            # reports needs_review; it never sends or calls begin again.
            begun = await bridge._json(session, 'POST', self.route + '/begin', request)
            if begun.get('state') != 'sending': raise ValueError('export_not_begun')
            qqid = None
            try:
                response = await asyncio.wait_for(bot.call_action('send_private_msg',
                    user_id=int(bridge.qq_owner), message=self.segments(filename, encoded), self_id=bridge.qq_bot), timeout=30)
                qqid = native_id(response)
                if qqid is not None and (len(qqid) > 32 or re.fullmatch(r'-?[0-9]+', qqid) is None
                                         or int(qqid) == 0): qqid = None
            except asyncio.CancelledError: raise
            except Exception: pass  # Ambiguous send, never use a new request ID to retry.
            ack = request | {'delivered': qqid is not None, 'qq_message_id': qqid}
            with bridge._db() as c:
                c.execute(f'UPDATE {self.journal_table} SET ack_json=? WHERE export_id=?',
                          (json.dumps(ack), item['export_id']))
            await self.retry_acks(session)

    async def run(self, session):
        from logging import getLogger
        logger = getLogger('dot4qq.gateway')
        while True:
            try: await self.flush(session)
            except asyncio.CancelledError: raise
            except Exception as exc: logger.warning('[Dot4QQ] File output worker error=%s', type(exc).__name__)
            await asyncio.sleep(1)  # Internal outbox polling, never a model/ChatGPT poll.
