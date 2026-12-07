"""Opt-in, bounded latency-tail diagnostic nudge for a private QQ MCP Events chat.

This is deliberately OFF by default. It may create one extra signed MCP event
for a recently delivered, still-unprocessed private message. The existing
prepare lease and commit idempotency remain the only source of reply authority.
It does NOT guarantee that the ChatGPT task service schedules a faster task.
"""
from __future__ import annotations

import hashlib
import os
import time


def _seconds(name: str, default: float, lo: float, hi: float) -> float:
    raw = os.getenv(name, "").strip()
    try:
        v = float(raw) if raw else default
    except ValueError as exc:
        raise ValueError(f"Invalid {name}") from exc
    if v != 0 and not lo <= v <= hi:
        raise ValueError(f"{name} must be 0 or in [{lo}, {hi}]")
    return v


def maybe_nudge(chat) -> bool:
    """Schedule max one reminder per incoming event; never bypass subscriptions.

    Called by the existing webhook worker. Uses the same signed delivery queue,
    subscription scope and dedupe controls as normal messages. No LLM/API calls.
    """
    threshold = _seconds("DOT4QQ_LATENCY_NUDGE_AFTER", 0, 20, 120)
    if not threshold:
        return False
    cooldown = _seconds("DOT4QQ_LATENCY_NUDGE_COOLDOWN", 90, 45, 3600)
    chat_id = os.getenv("DOT4QQ_QQ_CHAT_ID", "").strip()
    if not chat_id or not chat_id.startswith("qq-private-") or chat_id not in chat.cfg.chat_ids:
        return False

    from .service import EVENT, canonical, dumps, MAX_EVENT_BYTES
    from .qq_chat import utc

    now = time.time()
    reminder = None
    with chat.db.connect() as c:
        c.execute("BEGIN IMMEDIATE")
        # A running turn is authoritative. Never race its completion.
        busy = c.execute("""SELECT 1 FROM q4_turns WHERE chat_id=? AND state='open'
                AND expires_at>? LIMIT 1""", (chat_id, now)).fetchone()
        if busy:
            return False
        recent = c.execute("""SELECT created_at FROM q4_wakeups
            WHERE key LIKE 'latency-nudge-%' ORDER BY created_at DESC LIMIT 1""").fetchone()
        if recent and now - recent[0] < cooldown:
            return False
        # Old pending messages and never-delivered events do not qualify.
        # Only the earliest eligible message is checked each call.
        row = c.execute("""SELECT i.id, i.chat_id, i.sender_id, i.message_id,
                    i.text, i.received_at, m.qq_received_at
            FROM incoming i JOIN q4_messages m ON m.incoming_id=i.id
            LEFT JOIN outgoing o ON o.reply_to=i.id
            LEFT JOIN q4_handled h ON h.incoming_id=i.id
            WHERE i.chat_id=? AND m.qq_received_at>=? AND m.qq_received_at<=?
                  AND o.id IS NULL AND h.incoming_id IS NULL
                  AND EXISTS(SELECT 1 FROM deliveries d
                             WHERE d.event_id=i.id AND d.state='delivered')
                  AND NOT EXISTS(SELECT 1 FROM q4_wakeups w
                                 WHERE w.key='latency-nudge-'||i.id)
            ORDER BY m.qq_received_at ASC LIMIT 1""",
            (chat_id, now - 300, now)).fetchone()
        if not row:
            return False
        accepted = c.execute("""SELECT MIN(at) FROM q4_trace
            WHERE ref=? AND stage='webhook_accepted'""", (row['id'],)).fetchone()[0]
        if accepted is None or now - accepted < threshold:
            return False
        active = c.execute("""SELECT id FROM subscriptions
            WHERE name=? AND arguments=? AND expires_at>?""",
            (EVENT, canonical({'chat_id': chat_id}), now)).fetchall()
        if not active:
            return False

        key = 'latency-nudge-' + row['id']
        event_id = 'evt_latency_' + hashlib.sha256(row['id'].encode()).hexdigest()[:24]
        body = dumps({'eventId': event_id, 'name': EVENT, 'timestamp': utc(),
            'data': {'chat_id': row['chat_id'], 'sender_id': row['sender_id'],
                     'message_id': row['message_id'], 'text': row['text'],
                     'received_at': row['received_at']}, 'cursor': None})
        if len(body) > MAX_EVENT_BYTES:
            return False
        c.execute("INSERT INTO q4_wakeups(key,created_at) VALUES(?,?)", (key, now))
        for sub in active:
            c.execute("""INSERT OR IGNORE INTO deliveries(subscription_id,event_id,body)
                         VALUES(?,?,?)""", (sub['id'], event_id, body.decode('utf-8')))
        reminder = (event_id, row['id'], int((now - accepted) * 1000))
    if reminder is not None:
        event_id, original_id, lag_ms = reminder
        chat.emit('latency_watchdog_queued', event_id, original_event_id=original_id,
                  elapsed_from_accept_ms=lag_ms, strategy='single_extra_event')
        chat.notify(chat.wake)
        return True
    return False
