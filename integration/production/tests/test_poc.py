"""Offline tests: do not contact ChatGPT, QQ, DNS or the public internet."""
import base64
import hashlib
import hmac
import json
import secrets
from pathlib import Path

import httpx
import pytest

from app.service import Settings, create_app, signature, validate_url


class FakeSender:
    def __init__(self):
        self.received = []
        self.bad_delivery_status = None

    async def post(self, url, secret, sub_id, msg_id, obj):
        if obj.get("type") == "verification":
            return 200, json.dumps({"challenge": obj["challenge"]}).encode()
        self.received.append((sub_id, msg_id, obj))
        return self.bad_delivery_status or 200, b"{}"


@pytest.fixture
def config(tmp_path):
    return Settings(db_path=str(tmp_path / "db.sqlite"), mcp_token="m" * 40,
                    ingest_token="i" * 40, admin_token="a" * 40)


META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {"name": "pytest", "version": "0.1"},
        "io.modelcontextprotocol/clientCapabilities": {}}


def headers(method, token="m" * 40, name=None):
    h = {"Authorization": "Bearer " + token, "MCP-Protocol-Version": "2026-07-28",
         "Mcp-Method": method, "Accept": "application/json, text/event-stream"}
    if name:
        h["Mcp-Name"] = name
    return h


async def rpc(client, method, params=None, token="m" * 40, name=None):
    obj = {"jsonrpc": "2.0", "id": 10, "method": method,
           "params": {"_meta": META, **(params or {})}}
    return await client.post("/mcp", json=obj, headers=headers(method, token, name))


@pytest.mark.asyncio
async def test_discovery_and_access(config):
    app = create_app(config, FakeSender())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        unauth = await rpc(c, "server/discover", token="bad")
        assert unauth.status_code == 401
        result = (await rpc(c, "server/discover")).json()["result"]
        assert result["capabilities"]["events"] == {}
        assert result["supportedVersions"] == ["2026-07-28"]
        tools = (await rpc(c, "tools/list")).json()["result"]["tools"]
        assert {x["name"] for x in tools} == {
            "get_recent_messages", "get_pending_messages", "get_chat_history", "send_qq_reply",
            "prepare_qq_turn", "commit_qq_turn", "get_qq_turn_status", "read_qq_media",
            "get_qq_message", "find_qq_stickers",
        }
        events = (await rpc(c, "events/list")).json()["result"]["events"]
        assert events[0]["name"] == "qq.message.received"
        missing_header = await c.post("/mcp", json={"jsonrpc":"2.0", "id":1,
            "method":"tools/list", "params":{"_meta":META}},
            headers={"Authorization":"Bearer "+config.mcp_token,"MCP-Protocol-Version":"2026-07-28"})
        assert missing_header.status_code == 400
        assert missing_header.json()["error"]["code"] == -32020


@pytest.mark.asyncio
async def test_incoming_to_outbox_idempotent_and_whitelist(config):
    app = create_app(config, FakeSender())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        msg = {"chat_id":"demo-chat","sender_id":"demo-user","message_id":"m-1","text":"你好 dot！"}
        r = await c.post("/ingest/mock", json=msg, headers={"Authorization":"Bearer "+config.ingest_token})
        assert r.status_code == 200 and r.json()["created"]
        rr = await c.post("/ingest/mock", json=msg, headers={"Authorization":"Bearer "+config.ingest_token})
        assert not rr.json()["created"] and rr.json()["event_id"] == r.json()["event_id"]
        msgs = await rpc(c, "tools/call", {"name":"get_recent_messages", "arguments":{"chat_id":"demo-chat"}}, name="get_recent_messages")
        messages = msgs.json()["result"]["structuredContent"]["messages"]
        assert len(messages) == 1 and messages[0]["text"] == "你好 dot！"
        pending_before = await rpc(c, "tools/call", {"name":"get_pending_messages", "arguments":{"chat_id":"demo-chat"}}, name="get_pending_messages")
        assert len(pending_before.json()["result"]["structuredContent"]["messages"]) == 1
        reply = await rpc(c, "tools/call", {"name":"send_qq_reply", "arguments":{
            "chat_id":"demo-chat","message_id":"m-1","text":"你好，我收到了！"}}, name="send_qq_reply")
        assert reply.json()["result"]["structuredContent"]["created"]
        repeat = await rpc(c, "tools/call", {"name":"send_qq_reply", "arguments":{
            "chat_id":"demo-chat","message_id":"m-1","text":"重复写入"}}, name="send_qq_reply")
        old = repeat.json()["result"]["structuredContent"]
        assert old["created"] is False and old["text"] == "你好，我收到了！"
        pending_after = await rpc(c, "tools/call", {"name":"get_pending_messages", "arguments":{"chat_id":"demo-chat"}}, name="get_pending_messages")
        assert pending_after.json()["result"]["structuredContent"]["messages"] == []
        history = await rpc(c, "tools/call", {"name":"get_chat_history", "arguments":{"chat_id":"demo-chat"}}, name="get_chat_history")
        assert [x["role"] for x in history.json()["result"]["structuredContent"]["history"]] == ["user", "assistant"]
        admin = (await c.get("/admin/state", headers={"Authorization":"Bearer "+config.admin_token})).json()
        assert len(admin["outgoing"]) == 1
        unauthorized = await c.post("/ingest/mock", json={**msg,"sender_id":"stranger"},
                                    headers={"Authorization":"Bearer "+config.ingest_token})
        assert unauthorized.status_code == 403
        forbidden_chat = await rpc(c, "tools/call", {"name":"get_recent_messages", "arguments":{"chat_id":"secret"}}, name="get_recent_messages")
        assert forbidden_chat.json()["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_event_subscription_lifecycle(config):
    sender = FakeSender()
    app = create_app(config, sender)
    secret = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
    info = {"name": "qq.message.received", "arguments": {"chat_id": "demo-chat"},
            "delivery": {"mode": "webhook", "url": "https://receiver.example.com/cb", "secret": secret}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        a = await rpc(c, "events/subscribe", info)
        assert "result" in a.json(), a.json()
        sub = a.json()["result"]["id"]
        again = await rpc(c, "events/subscribe", info)
        assert sub == again.json()["result"]["id"]
        message = {"chat_id":"demo-chat","sender_id":"demo-user","message_id":"sub-msg", "text":"事件测试"}
        response = await c.post("/ingest/mock", json=message, headers={"Authorization":"Bearer "+config.ingest_token})
        assert response.json()["created"]
        assert await app.state.deliver_once() == 1
        assert len(sender.received) == 1
        assert sender.received[0][1] == response.json()["event_id"]
        assert sender.received[0][2]["data"]["text"] == "事件测试"
        assert sender.received[0][2]["name"] == "qq.message.received"
        b = await rpc(c, "events/unsubscribe", {**info, "delivery": {"mode":"webhook","url": info["delivery"]["url"]}})
        assert b.json()["result"] == {}
        msg2 = {**message, "message_id": "sub-msg-2"}
        await c.post("/ingest/mock", json=msg2, headers={"Authorization":"Bearer "+config.ingest_token})
        assert await app.state.deliver_once() == 0


@pytest.mark.asyncio
async def test_reject_private_callbacks_invalid_signing_secret(config):
    with pytest.raises(ValueError):
        validate_url("https://127.0.0.1/cb", frozenset())
    with pytest.raises(ValueError):
        validate_url("http://example.com/cb", frozenset())
    with pytest.raises(ValueError):
        validate_url("https://example.com:8443/cb", frozenset())
    app = create_app(config, FakeSender())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        data = {"name": "qq.message.received", "arguments": {"chat_id": "demo-chat"},
                "delivery": {"mode":"webhook","url":"https://receiver.example.com/cb","secret":"whsec_BAD"}}
        invalid = await rpc(c, "events/subscribe", data)
        assert invalid.json()["error"]["code"] == -32602
        bad_filter = await rpc(c, "events/subscribe", {**data, "arguments":{"chat_id":"someone-else"}})
        assert bad_filter.json()["error"]["code"] == -32602


def test_signature_matches_standard_webhooks():
    raw = secrets.token_bytes(32)
    secret = "whsec_" + base64.b64encode(raw).decode()
    body = b'{"eventId":"evt_1"}'
    stamp = "1790000000"
    got = signature(secret, "evt_1", stamp, body)
    expected = base64.b64encode(hmac.new(raw, b"evt_1." + stamp.encode() + b"." + body,
                                          hashlib.sha256).digest()).decode()
    assert got == "v1," + expected

@pytest.mark.asyncio
async def test_subscription_survives_restart_and_handles_410(config):
    secret = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
    subscribe = {"name": "qq.message.received", "arguments":{"chat_id":"demo-chat"},
                 "delivery":{"mode":"webhook","url":"https://receiver.example.com/cb","secret":secret}}
    sender = FakeSender()
    first = create_app(config, sender)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=first), base_url="http://test") as c:
        result = await rpc(c, "events/subscribe", subscribe)
        assert result.json()["result"]["id"].startswith("sub_")
    sender2 = FakeSender()
    sender2.bad_delivery_status = 410
    second = create_app(config, sender2)  # same persisted SQLite DB
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=second), base_url="http://test") as c:
        await c.post("/ingest/mock", json={"text":"retry/410 test", "message_id":"gone-1"},
                     headers={"Authorization": "Bearer "+config.ingest_token})
        assert await second.state.deliver_once() == 1
        assert len(sender2.received) == 1
        current = (await c.get("/admin/state", headers={"Authorization": "Bearer "+config.admin_token})).json()
        assert current["subscriptions"] == []
        assert current["deliveries"] == []  # cascaded when 410 removed the subscription


@pytest.mark.asyncio
async def test_failed_callback_verification_cannot_create_subscription(config):
    class RejectionSender(FakeSender):
        async def post(self, url, secret, sub_id, msg_id, obj):
            return 200, b'{"challenge":"wrong"}'
    app = create_app(config, RejectionSender())
    secret = "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        info = {"name": "qq.message.received", "arguments": {"chat_id": "demo-chat"},
                "delivery": {"mode": "webhook", "url": "https://receiver.example.com/cb", "secret": secret}}
        result = await rpc(c, "events/subscribe", info)
        assert result.json()["error"]["code"] == -32015
        state = (await c.get("/admin/state", headers={"Authorization":"Bearer "+config.admin_token})).json()
        assert state["subscriptions"] == []
