"""Local OAuth simulation only; does NOT assert ChatGPT has connected successfully."""
import base64
import hashlib
import re
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from app.oauth import CIMD_STABLE, REDIRECT_STABLE
from app.service import Settings, create_app

BASE = "https://dot4qq.example.test"
RES = BASE + "/mcp"
PWD = "THIS_IS_TEST_ONLY_PASSWORD_" + "p" * 36
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")

@pytest.fixture
def app(tmp_path):
    return create_app(Settings(
        db_path=str(tmp_path / "db.sqlite"),
        mcp_token="m" * 40, ingest_token="i" * 40, admin_token="a" * 40,
        oauth_base_url=BASE, oauth_login_password=PWD,
    ))


async def grant(c, *, verifier=VERIFIER, scope="qq:read qq:reply"):
    args = dict(response_type="code", client_id=CIMD_STABLE,
                redirect_uri=REDIRECT_STABLE, code_challenge=CHALLENGE,
                code_challenge_method="S256", scope=scope, state="STATES" * 5,
                resource=RES)
    r = await c.get("/oauth/authorize", params=args)
    assert r.status_code == 200 and "Dot QQ MCP" in r.text
    login_fail = await c.post("/oauth/authorize", data={**args, "password": "incorrect"})
    assert login_fail.status_code == 200 and "不正确" in login_fail.text
    good = await c.post("/oauth/authorize", data={**args, "password": PWD}, follow_redirects=False)
    assert good.status_code == 303 and good.headers["location"].startswith(REDIRECT_STABLE)
    query = parse_qs(urlparse(good.headers["location"]).query)
    assert query["state"] == [args["state"]] and query["iss"] == [BASE]
    return query["code"][0]


async def exchange(c, code, *, verifier=VERIFIER, resource=RES):
    return await c.post("/oauth/token", data={
        "grant_type": "authorization_code", "client_id": CIMD_STABLE,
        "redirect_uri": REDIRECT_STABLE, "code": code, "resource": resource,
        "code_verifier": verifier,
    })

META = {"io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientCapabilities":{},
        "io.modelcontextprotocol/clientInfo":{"name":"pytest","version":"1"}}
async def mcp(c, method, token=None, params=None, name=None):
    hdr = {"MCP-Protocol-Version":"2026-07-28", "Mcp-Method":method}
    if token:
        hdr["Authorization"] = "Bearer " + token
    if name:
        hdr["Mcp-Name"] = name
    return await c.post("/mcp", json={"jsonrpc":"2.0","id":9,"method":method,
                      "params":{"_meta":META,**(params or {})}}, headers=hdr)


@pytest.mark.asyncio
async def test_oauth_discovery_pkce_and_mcp_scope(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="http://test") as c:
        r = await mcp(c,"tools/list")
        assert r.status_code == 401 and "resource_metadata=" in r.headers["WWW-Authenticate"]
        prm = (await c.get("/.well-known/oauth-protected-resource")).json()
        assert prm["resource"] == RES
        assert (await c.get("/.well-known/oauth-protected-resource/mcp")).json() == prm
        m = (await c.get("/.well-known/oauth-authorization-server")).json()
        assert m["client_id_metadata_document_supported"] is False
        assert m["code_challenge_methods_supported"] == ["S256"]
        assert m["issuer"] == BASE
        code = await grant(c)
        invalid_verifier = await exchange(c,code,verifier="x" * 64)
        assert invalid_verifier.status_code == 400
        good = await exchange(c,code)
        assert good.status_code == 200, good.text
        auth = good.json()
        assert auth["access_token"] and auth["refresh_token"]
        replay = await exchange(c,code)
        assert replay.status_code == 400
        assert (await mcp(c,"tools/list", token=auth["access_token"])).status_code == 200
        event = await mcp(c,"events/list",token=auth["access_token"])
        assert event.json()["result"]["events"][0]["name"] == "qq.message.received"
        tools = (await mcp(c,"tools/list",token=auth["access_token"])).json()["result"]["tools"]
        assert {"type":"oauth2","scopes":["qq:reply"]} in next(x for x in tools if x["name"]=="send_qq_reply")["securitySchemes"]


@pytest.mark.asyncio
async def test_restrict_redirect_resource_password_and_refresh(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="http://test") as c:
        args = dict(response_type="code",client_id=CIMD_STABLE,redirect_uri="https://attacker.example/cb",
                state="longstate",resource=RES,code_challenge=CHALLENGE,code_challenge_method="S256")
        assert (await c.get("/oauth/authorize",params=args)).status_code == 400
        args["redirect_uri"] = REDIRECT_STABLE
        args["resource"] = "https://attacker.example/mcp"
        assert (await c.get("/oauth/authorize",params=args)).status_code == 400
        code = await grant(c,scope="qq:read")
        resp = await exchange(c,code)
        token = resp.json()["access_token"]
        r = await mcp(c,"tools/call",token=token,name="send_qq_reply",
                      params={"name":"send_qq_reply","arguments":{"chat_id":"demo-chat","message_id":"test","text":"hi"}})
        assert r.status_code == 401 and 'scope="qq:reply"' in r.headers["WWW-Authenticate"]
        old_refresh = resp.json()["refresh_token"]
        renew = await c.post("/oauth/token",data={"grant_type":"refresh_token", "client_id":CIMD_STABLE,
                          "refresh_token":old_refresh,"resource":RES})
        assert renew.status_code == 200
        assert renew.json()["refresh_token"] != old_refresh
        assert (await c.post("/oauth/token",data={"grant_type":"refresh_token", "client_id":CIMD_STABLE,
                          "refresh_token":old_refresh,"resource":RES})).status_code == 400
        assert (await mcp(c,"tools/list",token=renew.json()["access_token"])).status_code == 200


@pytest.mark.asyncio
async def test_callback_specific_client_binding(app):
    cid = "abc12345"
    args = dict(response_type="code", client_id=f"https://chatgpt.com/oauth/{cid}/client.json",
                redirect_uri=f"https://chatgpt.com/connector/oauth/{cid}",
                code_challenge=CHALLENGE, code_challenge_method="S256", scope="qq:read",
                state="abc123", resource=RES)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="http://test") as c:
        ok = await c.get("/oauth/authorize",params=args)
        assert ok.status_code == 200
        args["redirect_uri"] = REDIRECT_STABLE
        assert (await c.get("/oauth/authorize",params=args)).status_code == 400

@pytest.mark.asyncio
async def test_static_client_without_secret_pkce_refresh_and_scope(tmp_path):
    """This is the ChatGPT 'Custom OAuth client' UI path, not CIMD."""
    from app.oauth import OAuthConfig, REDIRECT_STABLE
    static_id = 'dotqq-test-client-123'
    app = create_app(Settings(
        db_path=str(tmp_path / 'static-db.sqlite'),
        mcp_token='m'*40, ingest_token='i'*40, admin_token='a'*40,
        oauth_base_url=BASE, oauth_login_password=PWD,
        oauth_client_id=static_id,
    ))
    args = {
        'response_type': 'code', 'client_id': static_id,
        'redirect_uri': REDIRECT_STABLE, 'scope': 'qq:read qq:reply',
        'code_challenge': CHALLENGE, 'code_challenge_method': 'S256',
        'state': 'statestatestatestate', 'resource': RES,
    }
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as c:
        meta = (await c.get('/.well-known/oauth-authorization-server')).json()
        assert 'none' in meta['token_endpoint_auth_methods_supported']
        assert meta['code_challenge_methods_supported'] == ['S256']
        login = await c.get('/oauth/authorize', params=args)
        assert login.status_code == 200
        wrong_id = await c.get('/oauth/authorize', params={**args, 'client_id': 'unknown-client-id'})
        assert wrong_id.status_code == 400
        wrong_redirect = await c.get('/oauth/authorize', params={**args, 'redirect_uri': 'https://evil.example/cb'})
        assert wrong_redirect.status_code == 400
        consent = await c.post('/oauth/authorize', data={**args, 'password': PWD}, follow_redirects=False)
        assert consent.status_code == 303
        code = parse_qs(urlparse(consent.headers['location']).query)['code'][0]
        bad_code = await c.post('/oauth/token', data={
            'grant_type': 'authorization_code', 'client_id': static_id,
            'redirect_uri': REDIRECT_STABLE, 'code': code, 'code_verifier': 'x'*64, 'resource': RES,
        })
        assert bad_code.status_code == 400
        token = await c.post('/oauth/token', data={
            'grant_type': 'authorization_code', 'client_id': static_id,
            'redirect_uri': REDIRECT_STABLE, 'code': code,
            'code_verifier': VERIFIER, 'resource': RES,
        })
        assert token.status_code == 200, token.text
        bearer = token.json()['access_token']
        assert (await mcp(c,'tools/list',token=bearer)).status_code == 200
        refresh = await c.post('/oauth/token', data={
            'grant_type': 'refresh_token', 'client_id': static_id,
            'refresh_token': token.json()['refresh_token'], 'resource': RES,
        })
        assert refresh.status_code == 200, refresh.text
        assert (await c.post('/oauth/token', data={
            'grant_type': 'refresh_token', 'client_id': 'attacker-client',
            'refresh_token': refresh.json()['refresh_token'], 'resource': RES,
        })).status_code == 401


@pytest.mark.asyncio
async def test_static_client_callback_is_pinned(tmp_path):
    callback = 'https://chatgpt.com/connector/oauth/abcDEF123'
    app = create_app(Settings(
        db_path=str(tmp_path / 'cb.sqlite'),
        mcp_token='m'*40, ingest_token='i'*40, admin_token='a'*40,
        oauth_base_url=BASE, oauth_login_password=PWD,
        oauth_client_id='dotqq-static-xyz', oauth_redirect_uri=callback,
    ))
    args = {
        'response_type': 'code', 'client_id': 'dotqq-static-xyz',
        'redirect_uri': callback, 'scope': 'qq:read',
        'code_challenge': CHALLENGE, 'code_challenge_method': 'S256',
        'state': 'test-state', 'resource': RES,
    }
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as c:
        assert (await c.get('/oauth/authorize', params=args)).status_code == 200
        assert (await c.get('/oauth/authorize', params={**args, 'redirect_uri': REDIRECT_STABLE})).status_code == 400
        assert (await c.get('/oauth/authorize', params={**args, 'redirect_uri': 'https://attacker.example'})).status_code == 400
