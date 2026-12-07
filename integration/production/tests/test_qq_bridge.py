"""Add-on tests. Run from the existing Dot4QQ project root after installation."""
from pathlib import Path
import time
from fastapi.testclient import TestClient
from app.service import Settings, create_app, EVENT, canonical


def make_app(monkeypatch, tmp_path: Path, *, enabled=True):
    monkeypatch.setenv("DOT4QQ_BRIDGE_ENABLED", "1" if enabled else "0")
    monkeypatch.setenv("DOT4QQ_BRIDGE_TOKEN", "b" * 40)
    monkeypatch.setenv("DOT4QQ_QQ_CHAT_ID", "qq-private-12345")
    monkeypatch.setenv("DOT4QQ_QQ_OWNER_ID", "12345")
    settings = Settings(
        db_path=str(tmp_path / "state.db"), mcp_token="m" * 40,
        ingest_token="i" * 40, admin_token="a" * 40,
        chat_ids=frozenset({"demo-chat", "qq-private-12345"}),
        sender_ids=frozenset({"demo-user", "12345"}),
    )
    return create_app(settings)


def auth():
    return {"Authorization": "Bearer " + "b" * 40}


def test_bridge_basic_auth_and_idempotency(monkeypatch, tmp_path):
    app = make_app(monkeypatch, tmp_path)
    client = TestClient(app)
    assert client.get("/bridge/health").status_code == 401
    assert client.get("/bridge/health", headers=auth()).json()["chat_id"] == "qq-private-12345"
    inbound = {"message_id": "onebot-102", "text": "Hello dot"}
    a = client.post("/bridge/incoming", json=inbound, headers=auth())
    assert a.status_code == 200 and a.json()["created"] is True
    b = client.post("/bridge/incoming", json=inbound, headers=auth())
    assert b.status_code == 200 and b.json()["created"] is False
    assert a.json()["event_id"] == b.json()["event_id"]
    assert client.post("/bridge/incoming", json={"text": "oops"}, headers=auth()).status_code == 422
    assert len(app.state.db.pending("qq-private-12345", 20)) == 1


def test_outbox_claim_ack_and_no_automatic_double_send(monkeypatch, tmp_path):
    app = make_app(monkeypatch, tmp_path)
    client = TestClient(app)
    client.post("/bridge/incoming", json={"message_id": "m1", "text": "hello"}, headers=auth())
    db = app.state.db
    reply = db.reply("qq-private-12345", "m1", "I am dot")
    assert reply["state"] == "simulated"
    first = client.post("/bridge/claim", json={}, headers=auth()).json()["reply"]
    assert first["text"] == "I am dot"
    assert client.post("/bridge/claim", json={}, headers=auth()).json()["reply"] is None
    wrong = client.post("/bridge/ack", json={
        "reply_id": first["reply_id"], "claim_token": "wrongwrongwrongwrong", "delivered": True
    }, headers=auth())
    assert wrong.status_code == 403
    ack = client.post("/bridge/ack", json={
        "reply_id": first["reply_id"], "claim_token": first["claim_token"],
        "delivered": True, "qq_message_id": "q100",
    }, headers=auth())
    assert ack.status_code == 200 and ack.json()["state"] == "sent"
    repeat = client.post("/bridge/ack", json={
        "reply_id": first["reply_id"], "claim_token": first["claim_token"], "delivered": True
    }, headers=auth())
    assert repeat.json()["replayed"] is True
    assert client.post("/bridge/claim", json={}, headers=auth()).json()["reply"] is None
    assert client.get("/bridge/status", headers=auth()).json()["outbox_states"] == {"sent": 1}


def test_failure_needs_review_and_does_not_reclaim(monkeypatch, tmp_path):
    app = make_app(monkeypatch, tmp_path)
    client = TestClient(app)
    client.post("/bridge/incoming", json={"message_id": "m2", "text": "hi"}, headers=auth())
    app.state.db.reply("qq-private-12345", "m2", "reply")
    claimed = client.post("/bridge/claim", json={}, headers=auth()).json()["reply"]
    ack = client.post("/bridge/ack", json={
        "reply_id": claimed["reply_id"], "claim_token": claimed["claim_token"], "delivered": False
    }, headers=auth())
    assert ack.json()["state"] == "needs_review"
    assert client.post("/bridge/claim", json={}, headers=auth()).json()["reply"] is None


def test_subscription_event_still_generated(monkeypatch, tmp_path):
    app = make_app(monkeypatch, tmp_path)
    db = app.state.db
    db.save_subscription("sub1", "test", EVENT, canonical({"chat_id": "qq-private-12345"}),
                         "https://connectors.api.openai.com/test", "whsec_" + "Q" * 44, time.time() + 3600)
    client = TestClient(app)
    resp = client.post("/bridge/incoming", json={"message_id": "m3", "text": "ping"}, headers=auth())
    assert resp.status_code == 200
    assert len(db.deliveries_due()) == 1


def test_bridge_disabled_by_default(monkeypatch, tmp_path):
    app = make_app(monkeypatch, tmp_path, enabled=False)
    client = TestClient(app)
    assert client.get("/bridge/health", headers=auth()).status_code == 404
