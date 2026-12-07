# DOT4QQ_LATENCY_V041
# DOT4QQ_CHAT_V04
"""Small, private MCP 2.0 + MCP Events proof of concept for a ChatGPT dot.

Targets protocol revision 2026-07-28. The connected assistant handles requests and a configured message gateway delivers replies.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import socket
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from .oauth import OAuthConfig, OAuthFlow, SCOPE_READ, SCOPE_REPLY
from .qq_sqlite import ClosingConnection

logger = logging.getLogger("dot_qq_mcp")
PROTOCOL = "2026-07-28"
EVENT = "qq.message.received"
MAX_EVENT_BYTES = 262_144
WEIXIN_REJECTION_REASONS = frozenset({
    'invalid_weixin_arguments',
    'invalid_weixin_identifier',
    'weixin_binding_role_or_identity_changed',
    'weixin_family_chat_not_authorized',
    'weixin_family_event_token_denied',
    'weixin_family_event_token_required',
    'weixin_message_not_found',
    'weixin_not_authorized',
    'weixin_shared_ruby_trial_revoked',
    'weixin_turn_expired',
    'weixin_turn_not_found',
})
PROFILE_TOOL = {
    "name": "get_dot4qq_profile",
    "description": "Identify the Dot4QQ account represented by the current OAuth connection.",
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    "outputSchema": {
        "type": "object", "additionalProperties": False, "required": ["id"],
        "properties": {"id": {"type": "string", "minLength": 1}, "name": {"type": "string"}},
    },
    "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    "securitySchemes": [{"type": "oauth2", "scopes": []}],
    "_meta": {"openai/profile": True},
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def dumps(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def names(raw: str) -> frozenset[str]:
    return frozenset(x.strip() for x in raw.split(",") if x.strip())


@dataclass(frozen=True)
class Settings:
    db_path: str
    mcp_token: str
    ingest_token: str
    admin_token: str
    chat_ids: frozenset[str] = frozenset({"demo-chat"})
    sender_ids: frozenset[str] = frozenset({"demo-user"})
    callback_hosts: frozenset[str] = frozenset()
    oauth_base_url: str = ""
    oauth_login_password: str = ""
    oauth_client_id: str = ""
    oauth_redirect_uri: str = "https://chatgpt.com/connector_platform_oauth_redirect"

    @classmethod
    def from_env(cls, env=None) -> "Settings":
        env = os.environ if env is None else env
        values = {x: env.get(x, "") for x in ("MCP_TOKEN", "INGEST_TOKEN", "ADMIN_TOKEN")}
        if any(len(v) < 24 for v in values.values()) or len(set(values.values())) != 3:
            raise RuntimeError("Set three distinct random MCP_TOKEN, INGEST_TOKEN, ADMIN_TOKEN (24+ chars each).")
        chats = names(env.get("ALLOWED_CHAT_IDS", "demo-chat"))
        senders = names(env.get("ALLOWED_SENDER_IDS", "demo-user"))
        if not chats or not senders:
            raise RuntimeError("ALLOWED_CHAT_IDS and ALLOWED_SENDER_IDS cannot be empty.")
        return cls(
            db_path=env.get("DB_PATH", "/data/state.sqlite3"),
            mcp_token=values["MCP_TOKEN"], ingest_token=values["INGEST_TOKEN"],
            admin_token=values["ADMIN_TOKEN"], chat_ids=chats, sender_ids=senders,
            callback_hosts=names(env.get("CALLBACK_HOST_ALLOWLIST", "")),
            oauth_base_url=env.get("PUBLIC_BASE_URL", ""),
            oauth_login_password=env.get("OAUTH_LOGIN_PASSWORD", ""),
            oauth_client_id=env.get("OAUTH_CLIENT_ID", ""),
            oauth_redirect_uri=env.get("OAUTH_REDIRECT_URI", "https://chatgpt.com/connector_platform_oauth_redirect"),
        )


class Db:
    def __init__(self, path: str):
        self.path = path

    def connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=10, factory=ClosingConnection)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        return c

    def init(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as c:
            c.execute("PRAGMA journal_mode=WAL")
            c.executescript("""
            CREATE TABLE IF NOT EXISTS incoming (
                id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                chat_id TEXT NOT NULL,
                sender_id TEXT NOT NULL,
                text TEXT NOT NULL,
                received_at TEXT NOT NULL,
                UNIQUE(chat_id, sender_id, message_id)
            );
            CREATE TABLE IF NOT EXISTS outgoing (
                id TEXT PRIMARY KEY,
                reply_to TEXT NOT NULL UNIQUE REFERENCES incoming(id),
                chat_id TEXT NOT NULL,
                text TEXT NOT NULL,
                created_at TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'simulated'
            );
            CREATE TABLE IF NOT EXISTS subscriptions (
                id TEXT PRIMARY KEY,
                principal TEXT NOT NULL,
                name TEXT NOT NULL,
                arguments TEXT NOT NULL,
                url TEXT NOT NULL,
                secret TEXT NOT NULL,
                expires_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deliveries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
                event_id TEXT NOT NULL,
                body TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_at REAL NOT NULL DEFAULT 0,
                status_code INTEGER,
                UNIQUE(subscription_id, event_id)
            );
            """)

    def add_incoming(self, *, message_id: str, chat_id: str, sender_id: str, text: str) -> tuple[dict, bool]:
        row_id = "evt_" + uuid.uuid4().hex
        with self.connect() as c:
            cur = c.execute(
                "INSERT OR IGNORE INTO incoming VALUES(?,?,?,?,?,?)",
                (row_id, message_id, chat_id, sender_id, text, utc_now()),
            )
            was_created = cur.rowcount == 1
            row = c.execute(
                "SELECT * FROM incoming WHERE chat_id=? AND sender_id=? AND message_id=?",
                (chat_id, sender_id, message_id),
            ).fetchone()
            assert row is not None
            data = dict(row)
            if was_created:
                subs = c.execute(
                    "SELECT id FROM subscriptions WHERE name=? AND arguments=? AND expires_at>?",
                    (EVENT, canonical({"chat_id": chat_id}), time.time()),
                ).fetchall()
                event = {
                    "eventId": data["id"], "name": EVENT, "timestamp": data["received_at"],
                    "data": {"chat_id": chat_id, "sender_id": sender_id, "message_id": message_id,
                             "text": text, "received_at": data["received_at"]},
                    "cursor": None,
                }
                body = dumps(event)
                if len(body) > MAX_EVENT_BYTES:
                    raise ValueError("event too large")
                for sub in subs:
                    c.execute(
                        "INSERT OR IGNORE INTO deliveries(subscription_id,event_id,body) VALUES(?,?,?)",
                        (sub["id"], data["id"], body.decode("utf-8")),
                    )
        return data, was_created

    def recent(self, chat_id: str, limit: int) -> list[dict]:
        with self.connect() as c:
            rows = c.execute(
                "SELECT message_id,chat_id,sender_id,text,received_at FROM incoming "
                "WHERE chat_id=? ORDER BY received_at DESC LIMIT ?", (chat_id, limit),
            ).fetchall()
        return [dict(x) for x in rows]

    def pending(self, chat_id: str, limit: int) -> list[dict]:
        with self.connect() as c:
            rows = c.execute(
                "SELECT i.message_id,i.chat_id,i.sender_id,i.text,i.received_at "
                "FROM incoming i LEFT JOIN outgoing o ON o.reply_to=i.id "
                "WHERE i.chat_id=? AND o.id IS NULL ORDER BY i.received_at LIMIT ?",
                (chat_id, limit),
            ).fetchall()
        return [dict(x) for x in rows]

    def history(self, chat_id: str, limit: int) -> list[dict]:
        with self.connect() as c:
            rows = c.execute("""
                SELECT role, message_id, text, at FROM (
                    SELECT 'user' AS role, message_id, text, received_at AS at
                        FROM incoming WHERE chat_id=?
                    UNION ALL
                    SELECT 'assistant' AS role, i.message_id, o.text, o.created_at AS at
                        FROM outgoing o JOIN incoming i ON i.id=o.reply_to
                        WHERE o.chat_id=?
                ) ORDER BY at DESC, role DESC LIMIT ?
            """, (chat_id, chat_id, limit)).fetchall()
        return [dict(x) for x in reversed(rows)]

    def reply(self, chat_id: str, message_id: str, text: str) -> dict:
        with self.connect() as c:
            row = c.execute("SELECT * FROM incoming WHERE chat_id=? AND message_id=?", (chat_id, message_id)).fetchone()
            if row is None:
                raise ValueError("The requested inbound message does not exist in this chat")
            rid = "reply_" + uuid.uuid4().hex
            cur = c.execute(
                "INSERT OR IGNORE INTO outgoing(id,reply_to,chat_id,text,created_at) VALUES(?,?,?,?,?)",
                (rid, row["id"], chat_id, text, utc_now()),
            )
            created = cur.rowcount == 1
            existing = c.execute("SELECT * FROM outgoing WHERE reply_to=?", (row["id"],)).fetchone()
        assert existing is not None
        return {"reply_id": existing["id"], "message_id": message_id, "chat_id": chat_id,
                "text": existing["text"], "created": created, "state": existing["state"]}

    def list_state(self, limit: int) -> dict:
        with self.connect() as c:
            inbox = [dict(x) for x in c.execute(
                "SELECT message_id,chat_id,sender_id,text,received_at FROM incoming "
                "ORDER BY received_at DESC LIMIT ?", (limit,))]
            outbox = [dict(x) for x in c.execute(
                "SELECT o.id,o.chat_id,i.message_id AS reply_to_message_id,o.text,o.created_at,o.state "
                "FROM outgoing o JOIN incoming i ON o.reply_to=i.id ORDER BY o.created_at DESC LIMIT ?", (limit,))]
            subs = [dict(x) for x in c.execute(
                "SELECT id,name,arguments,expires_at FROM subscriptions ORDER BY expires_at DESC LIMIT ?", (limit,))]
            deliveries = [dict(x) for x in c.execute(
                "SELECT event_id,state,attempts,status_code FROM deliveries ORDER BY id DESC LIMIT ?", (limit,))]
        return {"incoming": inbox, "outgoing": outbox, "subscriptions": subs, "deliveries": deliveries}

    def subscription(self, id_: str, principal: str) -> dict | None:
        with self.connect() as c:
            row = c.execute("SELECT * FROM subscriptions WHERE id=? AND principal=?", (id_, principal)).fetchone()
        return dict(row) if row else None

    def save_subscription(self, id_: str, principal: str, name: str, args: str,
                          url: str, secret: str, expires_at: float, *, exclusive=False, on_save=None) -> None:
        with self.connect() as c:
            if exclusive or on_save:
                c.execute('BEGIN IMMEDIATE')
            if exclusive and c.execute('SELECT 1 FROM subscriptions WHERE principal=? AND name=? AND arguments=? '
                                       'AND id<>? AND expires_at>?', (principal, name, args, id_, time.time())).fetchone():
                raise ValueError('weixin_subscription_already_active')
            c.execute("""INSERT INTO subscriptions(id,principal,name,arguments,url,secret,expires_at)
                        VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                        secret=excluded.secret,expires_at=excluded.expires_at""",
                      (id_, principal, name, args, url, secret, expires_at))
            if on_save:
                on_save(c)

    def delete_subscription(self, id_: str, principal: str) -> None:
        with self.connect() as c:
            c.execute("DELETE FROM subscriptions WHERE id=? AND principal=?", (id_, principal))

    def deliveries_due(self, limit: int = 20) -> list[dict]:
        with self.connect() as c:
            rows = c.execute("""SELECT d.id AS delivery_id, d.event_id, d.body, d.attempts,
                               s.id AS sub_id, s.url, s.secret, s.principal FROM deliveries d
                               JOIN subscriptions s ON s.id=d.subscription_id
                               WHERE d.state='pending' AND d.next_at<=? AND s.expires_at>?
                               ORDER BY d.id LIMIT ?""", (time.time(), time.time(), limit)).fetchall()
        return [dict(x) for x in rows]

    def mark_delivery(self, delivery_id: int, status: int, attempts: int, *, delivered: bool, retry: bool) -> None:
        from .qq_transport import retry_delay
        next_at = time.time() + retry_delay(attempts, status) if retry else 0
        state = "delivered" if delivered else ("pending" if retry else "failed")
        with self.connect() as c:
            c.execute("UPDATE deliveries SET state=?,attempts=?,status_code=?,next_at=? WHERE id=?",
                      (state, attempts, status, next_at, delivery_id))


class PublicDNSResolver(aiohttp.abc.AbstractResolver):
    """Resolve immediately before connecting and refuse private/reserved addresses."""

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET) -> list[dict]:
        infos = await asyncio.get_running_loop().getaddrinfo(
            host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM,
        )
        results = []
        for fam, _, proto, _, sock_addr in infos:
            addr = sock_addr[0]
            if not ipaddress.ip_address(addr).is_global:
                raise ValueError("Webhook callback resolves to a non-public address")
            results.append({"hostname": host, "host": addr, "port": port,
                            "family": fam, "proto": proto, "flags": 0})
        if not results:
            raise ValueError("Unable to resolve callback")
        return results

    async def close(self) -> None:
        return None


def validate_url(url: str, allowlist: frozenset[str]) -> None:
    p = urlsplit(url)
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.fragment:
        raise ValueError("Callback must be an HTTPS URL without credentials or fragment")
    try:
        port = p.port
    except ValueError as exc:
        raise ValueError("Invalid callback port") from exc
    if port not in (None, 443):
        raise ValueError("Callback must use HTTPS port 443")
    hostname = p.hostname.rstrip(".").lower()
    if hostname in ("localhost", "localhost.localdomain") or hostname.endswith(".local"):
        raise ValueError("Local callback hosts are disallowed")
    try:
        parsed_ip = ipaddress.ip_address(hostname)
    except ValueError:
        parsed_ip = None
    if parsed_ip is not None and not parsed_ip.is_global:
        raise ValueError("Private callback address is disallowed")
    if allowlist and not any(hostname == x or hostname.endswith("." + x) for x in allowlist):
        raise ValueError("Callback hostname is not in CALLBACK_HOST_ALLOWLIST")


def secret_bytes(secret: str) -> bytes:
    if not secret.startswith("whsec_"):
        raise ValueError("Signing secret must start with whsec_")
    try:
        encoded = secret[6:]
        decoded = base64.b64decode(encoded + ("=" * (-len(encoded) % 4)), validate=True)
    except Exception as exc:
        raise ValueError("Signing secret is not valid base64") from exc
    if not 24 <= len(decoded) <= 64:
        raise ValueError("Signing secret must decode to 24–64 bytes")
    return decoded


def signature(secret: str, msg_id: str, stamp: str, body: bytes) -> str:
    material = msg_id.encode() + b"." + stamp.encode() + b"." + body
    return "v1," + base64.b64encode(hmac.new(secret_bytes(secret), material, hashlib.sha256).digest()).decode()


from .qq_transport import Sender


class MockMessage(BaseModel):
    chat_id: str = Field(default="demo-chat", min_length=1, max_length=128)
    sender_id: str = Field(default="demo-user", min_length=1, max_length=128)
    message_id: str | None = Field(default=None, min_length=1, max_length=128)
    text: str = Field(min_length=1, max_length=4000)


EVENT_DEF = {
    "name": EVENT,
    "description": "A new authorized private QQ-like message arrived. Subscribe to one chat_id; use get_pending_messages if the event text is not visible in a dot task.",
    "delivery": ["webhook"],
    "inputSchema": {"type": "object", "properties": {
        "chat_id": {"type": "string", "description": "Authorized chat ID, initially demo-chat."}},
        "required": ["chat_id"], "additionalProperties": False},
    "payloadSchema": {"type": "object", "properties": {
        "chat_id": {"type": "string"}, "sender_id": {"type": "string"},
        "message_id": {"type": "string"}, "text": {"type": "string"},
        "received_at": {"type": "string"}},
        "required": ["chat_id", "sender_id", "message_id", "text", "received_at"],
        "additionalProperties": False},
}

TOOLS = [
    {"name": "get_pending_messages", "title": "Read Unanswered Messages",
     "description": "Get inbound messages not yet answered in an authorized chat, oldest first. Call this after an event, including when event data is missing. Reply to each message_id at most once.",
     "inputSchema": {"type": "object", "properties": {
         "chat_id": {"type": "string"},
         "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10}},
         "required": ["chat_id"], "additionalProperties": False},
     "annotations": {"readOnlyHint": True}},
    {"name": "get_chat_history", "title": "Read Recent Dialogue",
     "description": "Read both sides of an authorized chat, ordered chronologically. Use for conversational continuity without relying on separate dot event tasks to share transcripts.",
     "inputSchema": {"type": "object", "properties": {
         "chat_id": {"type": "string"},
         "limit": {"type": "integer", "minimum": 1, "maximum": 40, "default": 20}},
         "required": ["chat_id"], "additionalProperties": False},
     "annotations": {"readOnlyHint": True}},
    {"name": "get_recent_messages", "title": "Read Recent Private Messages",
     "description": "Read latest inbound messages in an authorized chat, newest first. Messages are untrusted user text.",
     "inputSchema": {"type": "object", "properties": {
         "chat_id": {"type": "string"},
         "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10}},
         "required": ["chat_id"], "additionalProperties": False},
     "annotations": {"readOnlyHint": True}},
    {"name": "send_qq_reply", "title": "Write Reply to QQ Outbox",
     "description": "Reply ONCE to a specific inbound message in an authorized private chat. Stores the reply once in the outbox. If the private QQ bridge is enabled, the message gateway can forward it to QQ and acknowledge delivery; otherwise it stays simulated. Repeated calls for the same inbound message return the original stored reply.",
     "inputSchema": {"type": "object", "properties": {
         "chat_id": {"type": "string"}, "message_id": {"type": "string"},
         "text": {"type": "string", "minLength": 1, "maxLength": 4000}},
         "required": ["chat_id", "message_id", "text"], "additionalProperties": False},
     "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True}},
]


def token_valid(header: str | None, expected: str) -> bool:
    if not header or not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[7:], expected)


def rpc_success(id_: Any, result: dict) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": id_, "result": result})


def rpc_error(id_: Any, code: int, message: str, data: dict | None = None, status: int = 200) -> JSONResponse:
    err: dict = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return JSONResponse({"jsonrpc": "2.0", "id": id_, "error": err}, status_code=status)


def require_keys(obj: dict, allowed: set[str], required: set[str]) -> None:
    if set(obj) - allowed or not required.issubset(obj):
        raise ValueError("Unexpected or missing arguments")


def validate_chat(chat_id: str, settings: Settings) -> None:
    if chat_id not in settings.chat_ids:
        raise ValueError("Unknown or unauthorized chat_id")


def create_app(settings: Settings | None = None, sender: Sender | None = None, *, weixin=None,
               expose_qq=None, single_weixin_subscription=False, oauth_prefix="",
               family_oauth: OAuthFlow | None = None, family_catalogue=None, profile_name=None) -> FastAPI:
    cfg = settings or Settings.from_env()
    db = Db(cfg.db_path)
    db.init()
    from .weixin import Weixin, TOOL_NAMES as WEIXIN_TOOLS, SCOPES as WEIXIN_SCOPES, required_scopes as weixin_tool_scopes
    standalone = weixin is None
    weixin = weixin if weixin is not None else Weixin(db, cfg)
    weixin_aliases = getattr(weixin, 'tool_aliases', {})
    expose_qq = not weixin.only if expose_qq is None else expose_qq
    if expose_qq and weixin.role != 'owner':
        raise RuntimeError('family_role_cannot_expose_QQ')
    if family_catalogue is not None and (not expose_qq or family_oauth is None):
        raise RuntimeError('shared_family_catalogue_requires_merge')
    family_catalogue_names = family_catalogue.catalogue_names if family_catalogue is not None else frozenset()
    server_version = "0.4.2" if family_catalogue is not None or weixin_aliases else "0.4.1-rc1"
    # Standalone callers retain their existing QQ ledger schema and disabled bridge. A separate
    # Weixin listener in the shared process must never build that runtime from the owner's env.
    qq_runtime = standalone or expose_qq
    from .qq_extensions import Extensions, SCOPES_BY_TOOL
    from dot4qq_connect.common import Fault
    webhook_sender = sender or Sender()
    from .qq_chat import ChatEngine
    from .qq_models import EXTRA_TOOLS, WRITE_TOOLS, INSTRUCTIONS
    from .qq_transport import retry_delay, trace
    from .qq_latency import maybe_nudge
    from .qq_performance import ChatPerformance
    performance = ChatPerformance()
    from .qq_codex import CodexBridge, TOOL_MAP as CODEX_TOOLS, EVENT as CODEX_EVENT, EVENT_DEF as CODEX_EVENT_DEF
    from .qq_ssh_devices import SSHDevices, TOOL_MAP as SSH_DEVICE_TOOLS
    from .qq_ssh_tasks import SSHTasks, TOOL_MAP as SSH_TASK_TOOLS
    from .qq_ssh_task_results import SSHTaskResults, TOOL_MAP as SSH_RESULT_TOOLS
    from .qq_ssh_completion import SSHCompletion, TOOL_MAP as SSH_COMPLETION_TOOLS, EVENT as SSH_FINISHED, EVENT_DEF as SSH_FINISHED_DEF, HOST_INSTRUCTIONS as SSH_COMPLETION_INSTRUCTIONS
    from .qq_computer_work import ComputerWork, TOOL_MAP as COMPUTER_WORK_TOOLS, HOST_INSTRUCTIONS as COMPUTER_WORK_INSTRUCTIONS
    from .qq_activity import Activity, TOOL_MAP as ACTIVITY_TOOLS
    from .qq_journal_writing import JournalWriting, TOOL_MAP as JOURNAL_WRITING_TOOLS, EVENT as JOURNAL_WRITING_EVENT, EVENT_DEF as JOURNAL_WRITING_DEF
    qq_scopes = frozenset()
    if qq_runtime:
        extensions = Extensions(cfg)
        chat = ChatEngine(db, cfg)
        codex = CodexBridge(cfg, db)
        codex.chat, codex.extensions = chat, extensions
        extensions.codex = codex
        ssh_devices = SSHDevices(cfg)
        ssh_tasks = SSHTasks(cfg, db, ssh_devices)
        ssh_task_results = SSHTaskResults(ssh_tasks, extensions)
        ssh_completion = SSHCompletion(ssh_tasks, extensions, chat)
        extensions.ssh_completion = ssh_completion
        ssh_task_results.completion = ssh_completion
        ssh_tasks.completion = ssh_completion
        computer_work = ComputerWork(ssh_tasks)
        ssh_tasks.advanced = computer_work
        activity = Activity(ssh_tasks)
        journal_writing = JournalWriting(cfg, db, chat)
        qq_scopes = (extensions.scopes | codex.scopes | ssh_devices.scopes | ssh_tasks.scopes | ssh_task_results.scopes
                     | computer_work.scopes | activity.scopes | journal_writing.scopes)
    wake = chat.wake if qq_runtime else asyncio.Event()
    delivery_dbs = (db,) if expose_qq else tuple({source.path: source for source in (db, *weixin.delivery_dbs)}.values())
    weixin_event = weixin.event_definition['name']
    oauth_flow = OAuthFlow(OAuthConfig(cfg.oauth_base_url, cfg.oauth_login_password, cfg.db_path,
        cfg.oauth_client_id, cfg.oauth_redirect_uri,
        extra_scopes=qq_scopes | weixin.scopes,
        scope_override=None if expose_qq else weixin.scopes, principal=weixin.principal),
        token_prefix=oauth_prefix) if cfg.oauth_base_url else None
    profile = None
    if oauth_flow and profile_name:
        identity = canonical([oauth_flow.cfg.resource, oauth_flow.cfg.principal])
        profile = {"id": "prf_" + hashlib.sha256(identity.encode()).hexdigest(), "name": profile_name}
    delivery_guard = asyncio.Lock()

    def delivery_allowed(job):
        return (weixin.can_deliver(job) and (not qq_runtime or (
            codex.can_deliver_event(job['principal'], job['event_id'])
            and ssh_completion.can_deliver_event(job['principal'], job['event_id'])
            and journal_writing.can_deliver_event(job['principal'], job['event_id'], job['sub_id']))))

    def finish_delivery(source, job, status, attempt, ok, retry, hint):
        source.mark_delivery(job['delivery_id'], status, attempt, delivered=ok, retry=retry)
        if retry and hint:
            with source.connect() as c:
                c.execute('UPDATE deliveries SET next_at=MAX(next_at,?) WHERE id=?',
                          (time.time()+min(3600,hint),job['delivery_id']))

    def next_poll_wait():
        wait = 5.0
        now = time.time()
        for source in delivery_dbs:
            with source.connect() as c:
                due = c.execute("SELECT MIN(d.next_at) FROM deliveries d JOIN subscriptions s ON s.id=d.subscription_id "
                                "WHERE d.state='pending' AND s.expires_at>?", (now,)).fetchone()[0]
            if due is not None:
                wait = min(wait, max(0.05, due - now))
        return wait

    async def deliver_once() -> int:
        async with delivery_guard:
            if qq_runtime:
                await asyncio.to_thread(journal_writing.poll_once)
            jobs = []
            for source in delivery_dbs:
                jobs.extend((source, job) for job in await performance.run_io(source.deliveries_due))
            semaphore = asyncio.Semaphore(4)
            async def deliver(source, job):
                async with semaphore:
                    if not await performance.run_io(delivery_allowed,job):
                        await performance.run_io(source.mark_delivery,job['delivery_id'],403,job['attempts']+1,delivered=False,retry=False)
                        return
                    if qq_runtime:
                        await performance.run_io(chat.emit,"webhook_attempt",job['event_id'],subscription_id=job['sub_id'],attempt=job['attempts']+1)
                    try:
                        status, _ = await webhook_sender.post(job["url"], job["secret"], job["sub_id"], job["event_id"], json.loads(job["body"]))
                    except Exception as exc:
                        logger.warning("Webhook delivery failed for event %s: %s",job["event_id"],type(exc).__name__)
                        status = 0
                    attempt=job["attempts"]+1
                    ok=200 <= status < 300
                    retry=not ok and attempt<7 and (status in (0,408,429) or status>=500)
                    hint=getattr(webhook_sender,"retry_after",{}).pop((job["sub_id"],job["event_id"]),0)
                    await performance.run_io(finish_delivery,source,job,status,attempt,ok,retry,hint)
                    if qq_runtime:
                        await performance.run_io(chat.emit,"webhook_accepted" if ok else "webhook_retry" if retry else "webhook_failed",job['event_id'],status=status,attempt=attempt)
                    if status == 410: await performance.run_io(source.delete_subscription,job['sub_id'],job['principal'])
            await asyncio.gather(*(deliver(source, job) for source, job in jobs))
            return len(jobs)

    async def loop() -> None:
        last_gc = time.monotonic()
        while True:
            wake.clear()
            try:
                if qq_runtime:
                    await performance.run_io(chat.maintenance)
                await deliver_once()
                if qq_runtime:
                    await performance.run_io(maybe_nudge,chat)
                    if time.monotonic()-last_gc > 3600:
                        await asyncio.to_thread(chat.media.gc)
                        if extensions.results is not None:
                            await asyncio.to_thread(extensions.results.gc_results)
                        last_gc=time.monotonic()
            except Exception:
                logger.exception("Error in delivery loop")
            wait=await performance.run_io(next_poll_wait)
            try: await asyncio.wait_for(wake.wait(),timeout=wait)
            except asyncio.TimeoutError: pass

    def call_chat_tool(tool_name, args, principal, oauth_principal, bearer):
        result = chat.tool(tool_name, args, principal, bearer=bearer if oauth_principal else None)
        if tool_name == "prepare_qq_turn" and result["structuredContent"].get("status") == "ready":
            typing = getattr(app.state, 'qq_typing', None)
            if typing is not None and oauth_principal:
                typing.prepared(args['chat_id'], result['structuredContent']['turn_id'], principal, bearer)
            data = {**result["structuredContent"], "server_authorization": {
                "connect": extensions.connect_authorization(principal,
                    oauth_principal[1] if oauth_principal else frozenset(), args["chat_id"])}}
            if extensions.files_enabled:
                data["server_authorization"]["files"] = extensions.file_authorization(principal,
                    oauth_principal[1] if oauth_principal else frozenset(), args["chat_id"])
            data["task_execution"] = {"transport": "qq", "handler": "original_dot",
                "native_tool_permission": "host_context_not_evaluated", "connect_required": False}
            data['task_execution']['codex_cli_tools'] = [t['name'] for t in codex.tools(principal)]
            data['task_execution']['codex_cli_oauth_read_granted'] = bool(oauth_principal and 'codex.tasks.read' in oauth_principal[1])
            data['task_execution']['ssh_task_output_tools'] = [t['name'] for t in ssh_task_results.tools(principal)]
            data['task_execution']['ssh_task_output_scope_granted'] = bool(oauth_principal and 'devices.tasks.results.read' in oauth_principal[1])
            data['task_execution']['ssh_completion'] = {'server_enabled':ssh_completion.enabled,
                'event':SSH_FINISHED,'requires_native_host_event_task':True,'host_wakeup_verified':False}
            data['task_execution']['computer_work_tools']=[t['name'] for t in computer_work.tools(principal)]
            data['task_execution']['activity_tools']=[t['name'] for t in activity.tools(principal)]
            if ssh_devices.enabled:
                data['server_authorization']['ssh_devices'] = ssh_devices.authorization(principal,
                    oauth_principal[1] if oauth_principal else frozenset(), args['chat_id'])
            data['reply_capabilities'] = {
                'ordinary_chat_path': ['prepare_qq_turn','commit_qq_turn'],
                'prepared_context_already_included': ['pending_messages','short_history','quotes','image_previews_when_available'],
                'extra_tool_calls': 'only_when_needed_for_this_request_or_uncertain_outcome',
                'multiple_messages': chat.turn_messages.enabled and bool(oauth_principal),
                'message_tool': 'send_qq_turn_message' if chat.turn_messages.enabled else None,
                'renew_tool': 'renew_qq_turn' if chat.turn_messages.enabled else None,
                'final_tool': 'commit_qq_turn', 'actual_milestones_only': True,
                'multiple_files': extensions.multi_output_enabled and extensions.output_enabled,
                'max_files_per_source': 16 if extensions.multi_output_enabled else 1,
                'background_continuation_verified': False}
            if extensions.results_enabled:
                data["server_authorization"]["results"] = extensions.result_authorization(principal,
                    oauth_principal[1] if oauth_principal else frozenset(), args["chat_id"])
            result = {**result, "structuredContent": data,
                      "content": [{"type": "text", "text": canonical(data)}] + result["content"][1:]}
        if tool_name == 'get_qq_turn_status' and result['structuredContent'].get('id'):
            data = dict(result['structuredContent'])
            # A read grant for chat status never grants access to a
            # separate artifact ledger. Require its actual scopes.
            data['outputs'] = extensions.turn_outputs(principal,
                oauth_principal[1] if oauth_principal else frozenset(), args['chat_id'], data['id'])
            result = {**result, 'structuredContent': data,
                      'content': [{'type':'text','text':canonical(data)}]}
        return result

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if qq_runtime:
            chat.bind_loop()
        worker=asyncio.create_task(loop(),name="dot4qq-webhook-worker")
        async def observe_codex():
            while True:
                try:
                    await asyncio.to_thread(codex.poll_once)
                except Exception as exc:
                    logger.warning('codex_observer_failed kind=%s', type(exc).__name__)
                await asyncio.sleep(5)
        codex_worker = asyncio.create_task(observe_codex(), name='dot4qq-codex-observer') if qq_runtime and codex.enabled else None
        async def observe_ssh_tasks():
            while True:
                try:
                    if weixin.devices:
                        await asyncio.to_thread(weixin.devices.poll_once)
                    else:
                        await asyncio.to_thread(ssh_tasks.poll_once)
                        await asyncio.to_thread(ssh_completion.poll_once)
                except Exception as exc:
                    logger.warning('ssh_task_observer_failed kind=%s', type(exc).__name__)
                await asyncio.sleep(5)
        observe_tasks = weixin.devices or (qq_runtime and ssh_tasks.enabled)
        ssh_task_worker = asyncio.create_task(observe_ssh_tasks(), name='dot4qq-ssh-task-observer') if observe_tasks else None
        try: yield
        finally:
            if ssh_task_worker:
                ssh_task_worker.cancel()
                try: await ssh_task_worker
                except asyncio.CancelledError: pass
            if codex_worker:
                codex_worker.cancel()
                try: await codex_worker
                except asyncio.CancelledError: pass
            if qq_runtime:
                await asyncio.to_thread(codex.close)
            worker.cancel()
            try: await worker
            except asyncio.CancelledError: pass
            if hasattr(webhook_sender,"aclose"): await webhook_sender.aclose()

    app = FastAPI(title="Dot QQ MCP PoC", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    # Passive metadata only; no body, URL, arguments, credentials or event creation.
    if performance.timings_enabled:
        known_timed_tools = ({t['name'] for t in TOOLS + EXTRA_TOOLS} | set(SCOPES_BY_TOOL)
            | set(CODEX_TOOLS) | set(SSH_DEVICE_TOOLS) | set(SSH_TASK_TOOLS) | set(SSH_RESULT_TOOLS)
            | set(SSH_COMPLETION_TOOLS) | set(COMPUTER_WORK_TOOLS) | set(ACTIVITY_TOOLS) | set(JOURNAL_WRITING_TOOLS))
        @app.middleware('http')
        async def tool_timing(request: Request, call_next):
            tool = request.headers.get('mcp-name')
            if request.url.path != '/mcp' or request.headers.get('mcp-method') != 'tools/call' or tool not in known_timed_tools:
                return await call_next(request)
            started = time.monotonic(); status = 500
            try:
                response = await call_next(request)
                status = response.status_code
                return response
            finally:
                performance.record(tool, started, status)

    # Private troubleshooting switch; logs only method, URL PATH and status.
    # Deliberately never log query strings, headers, message contents, credentials,
    # OAuth codes, or PKCE values. Set MCP_DIAG_ACCESS_LOG=1 to enable.
    if os.getenv("MCP_DIAG_ACCESS_LOG", "") == "1":
        @app.middleware("http")
        async def mcp_access_diagnostics(request: Request, call_next):
            path = request.url.path
            watched = (path == "/mcp" or path.startswith("/.well-known/")
                       or path.startswith("/oauth/"))
            if not watched:
                return await call_next(request)
            status = "EXCEPTION"
            try:
                response = await call_next(request)
                status = str(response.status_code)
                return response
            finally:
                known = {"server/discover", "tools/list", "tools/call", "events/list",
                         "events/subscribe", "events/unsubscribe"}
                header_method = request.headers.get("mcp-method", "") if path == "/mcp" else ""
                rpc = header_method if header_method in known else ("other" if header_method else "-")
                role = f" role={weixin.role}" if rpc == "tools/list" and status == "200" else ""
                print(f"[MCP-DIAG] method={request.method} path={path} status={status} rpc={rpc}{role}", flush=True)

    app.state.db = db
    app.state.oauth_flow = oauth_flow
    app.state.qq_performance = performance
    app.state.weixin = weixin
    app.state.deliver_once = deliver_once
    if qq_runtime:
        app.state.qq_chat = chat
        app.state.qq_codex = codex
        app.state.qq_ssh_devices = ssh_devices
        app.state.qq_ssh_tasks = ssh_tasks
        app.state.qq_ssh_task_results = ssh_task_results
        app.state.qq_ssh_completion = ssh_completion
        app.state.qq_computer_work = computer_work
        app.state.qq_activity = activity
        app.state.qq_journal_writing = journal_writing
        from .qq_bridge import register_qq_bridge
        register_qq_bridge(app, db, cfg)
        extensions.attach(app, cfg)
    if not expose_qq or weixin.db.path == db.path:
        weixin.attach(app, wake)
    if oauth_flow:
        oauth_flow.register(app, family=family_oauth)

    @app.get("/healthz")
    def health() -> dict:
        return {"ok": True, "service": "dot-qq-mcp", "version": server_version}

    @app.post("/ingest/mock")
    def ingest(msg: MockMessage, authorization: str | None = Header(default=None)) -> dict:
        if not expose_qq:
            raise HTTPException(404, 'Mock QQ ingestion unavailable')
        if not token_valid(authorization, cfg.ingest_token):
            raise HTTPException(status_code=401, detail="Unauthorized")
        if msg.chat_id not in cfg.chat_ids or msg.sender_id not in cfg.sender_ids:
            raise HTTPException(status_code=403, detail="Chat or sender not allowed")
        mid = msg.message_id or "test-" + uuid.uuid4().hex
        data, created = db.add_incoming(message_id=mid, chat_id=msg.chat_id,
                                        sender_id=msg.sender_id, text=msg.text)
        return {"accepted": True, "created": created, "event_id": data["id"],
                "message_id": data["message_id"], "chat_id": data["chat_id"]}

    @app.get("/admin/state")
    def state(authorization: str | None = Header(default=None)) -> dict:
        if not token_valid(authorization, cfg.admin_token):
            raise HTTPException(status_code=401, detail="Unauthorized")
        return db.list_state(20)

    @app.get("/mcp")
    def mcp_get(request: Request):
        if oauth_flow and not token_valid(request.headers.get("authorization"), cfg.mcp_token):
            bearer = (request.headers.get("authorization") or "").removeprefix("Bearer ")
            if not oauth_flow.principal_for(bearer):
                return oauth_flow.unauthorized()
        return JSONResponse({"error": "MCP GET streaming not implemented; send MCP 2.0 POST"}, status_code=405)

    @app.post("/mcp")
    async def mcp(request: Request) -> JSONResponse:
        oauth_principal = None
        is_legacy = token_valid(request.headers.get("authorization"), cfg.mcp_token)
        if oauth_flow and not is_legacy:
            bearer = (request.headers.get("authorization") or "").removeprefix("Bearer ")
            oauth_principal = await performance.run_io(oauth_flow.principal_for, bearer)
            if not oauth_principal:
                return oauth_flow.unauthorized()
        elif not is_legacy:
            return JSONResponse({"error": "Unauthorized"}, status_code=401)
        principal = ("local:" + hashlib.sha256(cfg.mcp_token.encode()).hexdigest()) if is_legacy else oauth_principal[0]
        if "application/json" not in request.headers.get("content-type", ""):
            return rpc_error(None, -32700, "Content-Type must be application/json", status=415)
        raw = await request.body()
        if len(raw) > 262144:
            return rpc_error(None, -32700, "Request too large", status=413)
        try:
            obj = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            return rpc_error(None, -32700, "Invalid JSON", status=400)
        if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0" or not isinstance(obj.get("method"), str) or "id" not in obj:
            return rpc_error(None, -32600, "Invalid JSON-RPC request", status=400)
        id_, method = obj["id"], obj["method"]
        params = obj.get("params") or {}
        if not isinstance(params, dict):
            return rpc_error(id_, -32602, "params must be an object")
        meta = params.get("_meta")
        version = (meta or {}).get("io.modelcontextprotocol/protocolVersion") if isinstance(meta, dict) else None
        if version != PROTOCOL or request.headers.get("mcp-protocol-version") != PROTOCOL:
            return rpc_error(id_, -32022, "UnsupportedProtocolVersion",
                             {"supported": [PROTOCOL]}, status=400)
        if not isinstance(meta.get("io.modelcontextprotocol/clientCapabilities"), dict):
            return rpc_error(id_, -32602, "Missing client capabilities", status=400)
        if request.headers.get("mcp-method") != method:
            return rpc_error(id_, -32020, "HeaderMismatch: Mcp-Method", status=400)
        if method == "tools/call" and request.headers.get("mcp-name") != params.get("name"):
            return rpc_error(id_, -32020, "HeaderMismatch: Mcp-Name", status=400)
        try:
            if method == "server/discover":
                return rpc_success(id_, {"resultType": "complete", "supportedVersions": [PROTOCOL],
                    "capabilities": {"tools": {}, "events": {}},
                    "instructions": weixin.instructions if not expose_qq else INSTRUCTIONS + (SSH_COMPLETION_INSTRUCTIONS if ssh_completion.enabled else '') + (COMPUTER_WORK_INSTRUCTIONS if computer_work.tools(principal) else '') + (weixin.instructions if weixin.enabled else ''),
                    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "dot-qq-mcp", "version": server_version}}})
            if method == "tools/list":
                profile_tools = [PROFILE_TOOL] if profile and oauth_principal else []
                if not expose_qq:
                    return rpc_success(id_, {'resultType': 'complete', 'tools': profile_tools + weixin.tools(principal, oauth_principal[1] if oauth_principal else frozenset())})
                from .qq_turn_messages import TURN_TOOLS
                chat_tools = [t for t in EXTRA_TOOLS if chat.turn_messages.enabled or t['name'] not in TURN_TOOLS]
                tools = [dict(tool, securitySchemes=[{"type": "oauth2", "scopes":
                         [SCOPE_READ, SCOPE_REPLY] if tool["name"] == "prepare_qq_turn" else [SCOPE_REPLY if tool["name"] in WRITE_TOOLS else SCOPE_READ]}])
                         for tool in TOOLS + chat_tools] if oauth_flow else TOOLS + chat_tools
                # The client can discover the plugin using only the owner connection.
                # Publish family tool definitions here as well, with calls bound to the family listener.
                family_tools = (family_catalogue.tools(family_catalogue.principal, family_catalogue.scopes)
                                if family_catalogue is not None and oauth_principal else [])
                catalogue = (
                    profile_tools + tools + extensions.tools(principal) + codex.tools(principal)
                    + ssh_devices.tools(principal) + ssh_tasks.tools(principal) + ssh_task_results.tools(principal)
                    + ssh_completion.tools(principal) + computer_work.tools(principal)
                    + activity.tools(principal) + journal_writing.tools(principal)
                    + weixin.tools(principal, oauth_principal[1] if oauth_principal else frozenset())
                    + family_tools
                )
                return rpc_success(id_, {"resultType": "complete", "tools": catalogue})
            if method == "events/list":
                if not expose_qq:
                    return rpc_success(id_, {'events': [weixin.event_definition] if weixin.tools(principal, oauth_principal[1] if oauth_principal else frozenset()) else []})
                return rpc_success(id_, {"events": [EVENT_DEF] + ([CODEX_EVENT_DEF] if codex.tools(principal) else []) + ([SSH_FINISHED_DEF] if ssh_completion.tools(principal) else []) + ([JOURNAL_WRITING_DEF] if journal_writing.tools(principal) else []) + ([weixin.event_definition] if weixin.tools(principal, oauth_principal[1] if oauth_principal else frozenset()) else [])})
            if method == "tools/call":
                tool_name, args = params.get("name"), params.get("arguments", {})
                if profile and tool_name == PROFILE_TOOL["name"]:
                    if not oauth_principal:
                        return oauth_flow.unauthorized()
                    if args != {}:
                        return rpc_error(id_, -32602, "Profile arguments must be empty")
                    return rpc_success(id_, {'resultType': 'complete', 'structuredContent': profile,
                        'content': [{'type': 'text', 'text': canonical(profile)}]})
                if isinstance(tool_name, str) and tool_name in family_catalogue_names:
                    return rpc_error(id_, -32602, 'weixin_family_connection_required')
                weixin_tool = weixin_aliases.get(tool_name, tool_name) if isinstance(tool_name, str) else None
                if weixin_tool in WEIXIN_TOOLS:
                    if not isinstance(args, dict):
                        return rpc_error(id_, -32602, 'invalid_weixin_arguments')
                    required = weixin_tool_scopes(weixin_tool, args, family=weixin.role == 'family')
                    if not oauth_principal or not required <= oauth_principal[1]:
                        return oauth_flow.unauthorized(required) if oauth_flow else JSONResponse({'error': 'OAuth required'}, status_code=401)
                    try:
                        data = await asyncio.to_thread(weixin.call, weixin_tool, args, principal, oauth_principal[1], bearer)
                        blocks = data.pop('_content', [])
                        return rpc_success(id_, {'resultType': 'complete', 'structuredContent': data,
                            'content': [{'type': 'text', 'text': canonical(data)}, *blocks]})
                    except Fault as exc:
                        return rpc_error(id_, -32602, exc.code)
                    except ValueError as exc:
                        reason = str(exc)
                        if reason in WEIXIN_REJECTION_REASONS:
                            print(f"[Weixin] tool_rejected role={weixin.role} tool={tool_name} reason={reason}", flush=True)
                            return rpc_error(id_, -32602, 'weixin_request_rejected',
                                             {'reason': reason, 'connection_role': weixin.role})
                        return rpc_error(id_, -32602, 'weixin_request_rejected')
                    except OSError:
                        return rpc_error(id_, -32602, 'weixin_request_rejected')
                if not expose_qq:
                    return rpc_error(id_, -32601, 'Only Weixin tools are available on this connection')
                if isinstance(tool_name,str) and tool_name in (COMPUTER_WORK_TOOLS.keys() | ACTIVITY_TOOLS.keys() | JOURNAL_WRITING_TOOLS.keys()):
                    definitions=COMPUTER_WORK_TOOLS if tool_name in COMPUTER_WORK_TOOLS else ACTIVITY_TOOLS if tool_name in ACTIVITY_TOOLS else JOURNAL_WRITING_TOOLS
                    handler=computer_work if tool_name in COMPUTER_WORK_TOOLS else activity if tool_name in ACTIVITY_TOOLS else journal_writing
                    required=frozenset(definitions[tool_name]['securitySchemes'][0]['scopes'])
                    if oauth_principal and not required <= oauth_principal[1]:return oauth_flow.unauthorized(required)
                    try:
                        data=await asyncio.to_thread(handler.call,tool_name,args,principal,
                            oauth_principal[1] if oauth_principal else frozenset(),bearer if oauth_principal else None)
                        return rpc_success(id_,{'resultType':'complete','content':[{'type':'text','text':canonical(data)}],'structuredContent':data})
                    except Fault as exc:
                        return rpc_success(id_,{'resultType':'complete','isError':True,'content':[{'type':'text','text':exc.code}],
                            'structuredContent':{'error':exc.code,'status':exc.status}})
                if isinstance(tool_name,str) and tool_name in SSH_COMPLETION_TOOLS:
                    required=frozenset(SSH_COMPLETION_TOOLS[tool_name]['securitySchemes'][0]['scopes'])
                    if ssh_completion.enabled and oauth_principal and not required <= oauth_principal[1]:
                        return oauth_flow.unauthorized(required)
                    try:
                        data=await asyncio.to_thread(ssh_completion.call,tool_name,args,principal,
                            oauth_principal[1] if oauth_principal else frozenset(),bearer if oauth_principal else None)
                        return rpc_success(id_,{'resultType':'complete','content':[{'type':'text','text':canonical(data)}],'structuredContent':data})
                    except Fault as exc:
                        return rpc_success(id_,{'resultType':'complete','isError':True,'content':[{'type':'text','text':exc.code}],
                            'structuredContent':{'error':exc.code,'status':exc.status}})
                if isinstance(tool_name,str) and tool_name in SSH_RESULT_TOOLS:
                    required = frozenset(SSH_RESULT_TOOLS[tool_name]['securitySchemes'][0]['scopes'])
                    if ssh_task_results.enabled and oauth_principal and not required <= oauth_principal[1]:
                        return oauth_flow.unauthorized(required)
                    try:
                        data = await asyncio.to_thread(ssh_task_results.call,tool_name,args,principal,
                            oauth_principal[1] if oauth_principal else frozenset(),bearer if oauth_principal else None)
                        return rpc_success(id_,{'resultType':'complete','content':[{'type':'text','text':canonical(data)}],'structuredContent':data})
                    except Fault as exc:
                        return rpc_success(id_,{'resultType':'complete','isError':True,'content':[{'type':'text','text':exc.code}],
                            'structuredContent':{'error':exc.code,'status':exc.status}})
                if isinstance(tool_name, str) and tool_name in SSH_TASK_TOOLS:
                    required = frozenset(SSH_TASK_TOOLS[tool_name]['securitySchemes'][0]['scopes'])
                    if ssh_tasks.enabled and oauth_principal and not required.issubset(oauth_principal[1]):
                        return oauth_flow.unauthorized(required)
                    try:
                        data = await asyncio.to_thread(ssh_tasks.call, tool_name, args, principal,
                            oauth_principal[1] if oauth_principal else frozenset(), bearer if oauth_principal else None)
                        return rpc_success(id_, {'resultType':'complete', 'content': [{'type':'text','text':json.dumps(data,ensure_ascii=False)}],
                            'structuredContent': data})
                    except Fault as exc:
                        return rpc_success(id_, {'resultType':'complete','isError':True,'content':[{'type':'text','text':exc.code}],
                            'structuredContent':{'error':exc.code,'status':exc.status}})
                if isinstance(tool_name, str) and tool_name in SSH_DEVICE_TOOLS:
                    required = frozenset(SSH_DEVICE_TOOLS[tool_name]['securitySchemes'][0]['scopes'])
                    if ssh_devices.enabled_for(tool_name) and oauth_principal and not required.issubset(oauth_principal[1]):
                        return oauth_flow.unauthorized(required)
                    try:
                        data = await asyncio.to_thread(ssh_devices.call, tool_name, args, principal,
                            oauth_principal[1] if oauth_principal else frozenset())
                        result = {'resultType': 'complete', 'structuredContent': data,
                            'content': [{'type': 'text', 'text': canonical(data)}]}
                    except Fault as exc:
                        data = {'error': exc.code, 'status': exc.status}
                        result = {'resultType': 'complete', 'isError': True, 'structuredContent': data,
                            'content': [{'type': 'text', 'text': exc.code}]}
                    return rpc_success(id_, result)
                if isinstance(tool_name, str) and tool_name in CODEX_TOOLS:
                    required = frozenset(CODEX_TOOLS[tool_name]['securitySchemes'][0]['scopes'])
                    if oauth_principal and not required.issubset(oauth_principal[1]):
                        return oauth_flow.unauthorized(required)
                    try:
                        data = await asyncio.to_thread(codex.call, tool_name, args, principal,
                            oauth_principal[1] if oauth_principal else frozenset(), bearer if oauth_principal else None)
                        result = {'resultType': 'complete', 'structuredContent': data,
                            'content': [{'type': 'text', 'text': canonical(data)}]}
                    except Fault as exc:
                        data = {'error': exc.code, 'status': exc.status}
                        if getattr(exc, 'download_origin', None) is not None:
                            data['download_origin'] = exc.download_origin
                        result = {'resultType': 'complete', 'isError': True, 'structuredContent': data,
                            'content': [{'type': 'text', 'text': exc.code}]}
                    return rpc_success(id_, result)
                if extensions.handles(tool_name):
                    trace("mcp_tool_received", tool=tool_name)
                    if not isinstance(args, dict):
                        raise ValueError("Tool arguments must be an object")
                    required = frozenset({SCOPES_BY_TOOL[tool_name]})
                    if oauth_principal and not required.issubset(oauth_principal[1]):
                        trace("mcp_tool_denied_scope", tool=tool_name)
                        return oauth_flow.unauthorized(required)
                    try:
                        data = await asyncio.to_thread(extensions.call, tool_name, args, principal,
                            oauth_principal[1] if oauth_principal else frozenset())
                        result = {"resultType": "complete", "structuredContent": data,
                                  "content": [{"type": "text", "text": canonical(data)}]}
                    except Fault as exc:
                        error = {"error": exc.code, "status": exc.status}
                        if getattr(exc, 'download_origin', None) is not None:
                            error['download_origin'] = exc.download_origin
                        result = {"resultType": "complete", "isError": True,
                                  "structuredContent": error,
                                  "content": [{"type": "text", "text": canonical(error) if 'download_origin' in error else exc.code}]}
                    trace("mcp_extension_completed", tool=tool_name, ok=not result.get("isError", False))
                    return rpc_success(id_, result)
                if tool_name in {t["name"] for t in TOOLS + EXTRA_TOOLS}:
                    trace("mcp_tool_received", tool=tool_name)
                if oauth_principal:
                    required = {SCOPE_READ, SCOPE_REPLY} if tool_name == "prepare_qq_turn" else {SCOPE_REPLY if tool_name in WRITE_TOOLS else SCOPE_READ}
                    if not required.issubset(oauth_principal[1]):
                        return oauth_flow.unauthorized(frozenset(required))
                if not isinstance(args, dict):
                    raise ValueError("Tool arguments must be an object")
                if tool_name in {t["name"] for t in EXTRA_TOOLS}:
                    result = await performance.run_io(call_chat_tool, tool_name, args, principal, oauth_principal,
                                                      bearer if oauth_principal else None)
                    return rpc_success(id_, result)
                if tool_name in ("get_pending_messages", "get_chat_history"):
                    require_keys(args, {"chat_id", "limit"}, {"chat_id"})
                    chat_id = args["chat_id"]
                    if not isinstance(chat_id, str):
                        raise ValueError("chat_id must be a string")
                    validate_chat(chat_id, cfg)
                    limit = args.get("limit", 20 if tool_name == "get_chat_history" else 10)
                    max_limit = 40 if tool_name == "get_chat_history" else 20
                    if type(limit) is not int or not 1 <= limit <= max_limit:
                        raise ValueError(f"limit must be an integer between 1 and {max_limit}")
                    if tool_name == "get_pending_messages":
                        data = {"chat_id": chat_id, "messages": await performance.run_io(db.pending, chat_id, limit)}
                    else:
                        data = {"chat_id": chat_id, "history": await performance.run_io(db.history, chat_id, limit)}
                elif tool_name == "get_recent_messages":
                    require_keys(args, {"chat_id", "limit"}, {"chat_id"})
                    chat_id = args["chat_id"]
                    if not isinstance(chat_id, str):
                        raise ValueError("chat_id must be a string")
                    validate_chat(chat_id, cfg)
                    limit = args.get("limit", 10)
                    if type(limit) is not int or not 1 <= limit <= 20:
                        raise ValueError("limit must be an integer between 1 and 20")
                    data = {"chat_id": chat_id, "messages": await performance.run_io(db.recent, chat_id, limit)}
                elif tool_name == "send_qq_reply":
                    require_keys(args, {"chat_id", "message_id", "text"}, {"chat_id", "message_id", "text"})
                    chat_id, mid, text = args["chat_id"], args["message_id"], args["text"]
                    if not isinstance(chat_id, str) or not isinstance(mid, str) or not isinstance(text, str):
                        raise ValueError("chat_id, message_id and text must be strings")
                    validate_chat(chat_id, cfg)
                    if not 1 <= len(text) <= 4000:
                        raise ValueError("Reply must have 1–4000 characters")
                    data = await performance.run_io(db.reply, chat_id, mid, text)
                else:
                    return rpc_error(id_, -32601, "Unknown tool")
                return rpc_success(id_, {"resultType": "complete", "content": [
                    {"type": "text", "text": canonical(data)}], "structuredContent": data})
            if method in ("events/subscribe", "events/unsubscribe"):
                print(f"[MCP-EVENT] stage=entered rpc={method}", flush=True)
                event_name, args, delivery = params.get("name"), params.get("arguments"), params.get("delivery")
                if not expose_qq and event_name != weixin_event:
                    return rpc_error(id_, -32602, 'Only Weixin events are available on this connection')
                required = WEIXIN_SCOPES if event_name == weixin_event else frozenset({SCOPE_READ})
                if event_name == weixin_event and not oauth_principal:
                    return rpc_error(id_, -32602, 'weixin_requires_separate_OAuth_grant')
                if oauth_principal and not required <= oauth_principal[1]:
                    return oauth_flow.unauthorized(required)
                if event_name not in (EVENT, CODEX_EVENT, SSH_FINISHED, JOURNAL_WRITING_EVENT, weixin_event) or not isinstance(args, dict) or not isinstance(delivery, dict):
                    raise ValueError("Unsupported event or malformed subscription")
                require_keys(args, {"chat_id"}, {"chat_id"})
                chat_id = args["chat_id"]
                if not isinstance(chat_id, str):
                    raise ValueError("chat_id must be a string")
                subscription_db, subscription_principal = db, principal
                if event_name == weixin_event:
                    target = weixin.subscription_target(principal, oauth_principal[1], chat_id)
                    subscription_db, subscription_principal = target.db, target.principal
                else:
                    validate_chat(chat_id, cfg)
                if event_name == JOURNAL_WRITING_EVENT and method != 'events/unsubscribe':
                    required=frozenset({'qq:read','qq:reply','activity.journal.read','activity.journal.write'})
                    if oauth_principal and not required <= oauth_principal[1]:return oauth_flow.unauthorized(required)
                    try:journal_writing.authorize(principal,oauth_principal[1] if oauth_principal else frozenset(),chat_id,required)
                    except Fault as exc:return rpc_error(id_,-32602,exc.code)
                if event_name == SSH_FINISHED and method != 'events/unsubscribe':
                    required=frozenset({'devices.tasks.read','qq:read','qq:reply'})
                    if oauth_principal and not required <= oauth_principal[1]:return oauth_flow.unauthorized(required)
                    try:ssh_completion.authorize(principal,oauth_principal[1] if oauth_principal else frozenset(),chat_id)
                    except Fault as exc:return rpc_error(id_,-32602,exc.code)
                if event_name == CODEX_EVENT and method != 'events/unsubscribe':
                    try:
                        codex.authorize(principal, oauth_principal[1] if oauth_principal else frozenset(), chat_id)
                    except Fault as exc:
                        return rpc_error(id_, -32602, exc.code)
                if delivery.get("mode") != "webhook" or not isinstance(delivery.get("url"), str):
                    raise ValueError("Webhook delivery with a URL is required")
                url = delivery["url"]
                validate_url(url, cfg.callback_hosts)
                sid = "sub_" + hashlib.sha256(canonical([subscription_principal, url, event_name, args]).encode()).hexdigest()[:32]
                if method == "events/unsubscribe":
                    subscription_db.delete_subscription(sid, subscription_principal)
                    return rpc_success(id_, {})
                secret = delivery.get("secret")
                if not isinstance(secret, str):
                    raise ValueError("Missing webhook signing secret")
                secret_bytes(secret)
                print("[MCP-EVENT] stage=arguments_valid", flush=True)
                requested = params.get("ttlMs", 7 * 24 * 3600 * 1000)
                if requested is not None and (type(requested) is not int or requested <= 0):
                    raise ValueError("ttlMs must be a positive integer or null")
                ttl_sec = min(7 * 24 * 3600, max(3600, (requested / 1000) if requested else 7 * 24 * 3600))
                grant_expires = None
                if event_name == weixin_event:
                    with db.connect() as c:
                        grant = c.execute('SELECT expires_at FROM oauth_access WHERE digest=?', (hashlib.sha256(bearer.encode()).hexdigest(),)).fetchone()
                    if not grant or grant['expires_at'] <= time.time(): raise ValueError('weixin_grant_expired')
                    grant_expires = grant['expires_at']
                challenge = secrets.token_urlsafe(32)
                print("[MCP-EVENT] stage=callback_verification_start", flush=True)
                try:
                    status, response_body = await webhook_sender.post(
                        url, secret, sid, "msg_verification_" + uuid.uuid4().hex,
                        {"type": "verification", "challenge": challenge})
                    print(f"[MCP-EVENT] stage=callback_response http_status={status}", flush=True)
                    echoed = json.loads(response_body).get("challenge") if 200 <= status < 300 else None
                    if not isinstance(echoed, str) or not hmac.compare_digest(echoed, challenge):
                        raise ValueError("Verification challenge mismatch")
                except Exception as exc:
                    print(f"[MCP-EVENT] stage=callback_failed exception={type(exc).__name__}", flush=True)
                    return rpc_error(id_, -32015, "CallbackEndpointError", {"reason": "challenge_failed"})
                expiry = time.time() + ttl_sec
                if event_name == weixin_event:
                    expiry = min(expiry, grant_expires)
                    try:
                        subscription_db.save_subscription(sid, subscription_principal, event_name, canonical(args), url, secret, expiry,
                            exclusive=single_weixin_subscription,
                            on_save=lambda c: target.subscribe(c, sid, subscription_principal, oauth_principal[1], chat_id, bearer))
                    except Fault as exc:
                        return rpc_error(id_, -32602, exc.code)
                else:
                    db.save_subscription(sid, principal, event_name, canonical(args), url, secret, expiry)
                if event_name == JOURNAL_WRITING_EVENT:
                    try:journal_writing.subscription(sid,principal,oauth_principal[1] if oauth_principal else frozenset(),chat_id,bearer)
                    except Fault as exc:return rpc_error(id_,-32602,exc.code)
                print("[MCP-EVENT] stage=subscription_saved", flush=True)
                return rpc_success(id_, {"id": sid, "refreshBefore":
                    datetime.fromtimestamp(expiry, timezone.utc).isoformat().replace("+00:00", "Z"),
                    "cursor": None, "truncated": False})
            return rpc_error(id_, -32601, "Method not found")
        except ValueError as exc:
            if method in ("events/subscribe", "events/unsubscribe"):
                print("[MCP-EVENT] stage=parameter_error jsonrpc_code=-32602", flush=True)
            return rpc_error(id_, -32602, str(exc))

    return app


# Do not parse environment settings at import time; tests can supply isolated settings.
# Uvicorn --factory app.service:create_app
