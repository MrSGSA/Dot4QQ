"""Private OAuth 2.1 authorization-code + PKCE with separate account grant stores.

Not an audited general-purpose identity provider. Accepts a single configured
public OAuth client ID plus the legacy allowlisted ChatGPT CIMD identities.
Only password-authenticated authorization-code + S256 PKCE grants are issued.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from dot4qq_core.weixin_permissions import (CHAT_SCOPES, DOCUMENT_READ, DOCUMENT_REPLY, DOCUMENT_SCOPES,
                                            MEDIA_READ, MEDIA_REPLY)
from .qq_sqlite import ClosingConnection

SCOPE_READ = "qq:read"
SCOPE_REPLY = "qq:reply"
SCOPES = frozenset({SCOPE_READ, SCOPE_REPLY})
CIMD_STABLE = "https://chatgpt.com/oauth/client.json"
REDIRECT_STABLE = "https://chatgpt.com/connector_platform_oauth_redirect"
# If ChatGPT selects the older callback-specific CIMD form, accept it only if
# its callback ID matches exactly in the redirect URI (no open redirects).
CIMD_BY_ID = re.compile(r"https://chatgpt\.com/oauth/([a-zA-Z0-9_-]{6,128})/client\.json\Z")
PKCE_PATTERN = re.compile(r"[a-zA-Z0-9._~-]{43,128}\Z")
FORM_MAX = 16_384
# The dot cannot occur in existing urlsafe grants. The prefix routes the request;
# authentication still verifies the token, its audience and its expiry.
FAMILY_OAUTH_PREFIX = "wxfamily."


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def challenge_for(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")


# A provided OAuth client uses one registered, pinned ChatGPT redirect. We use
# a public client (no secret); PKCE and the owner password protect the flow.
CALLBACK_BY_ID = re.compile(r"https://chatgpt\.com/connector/oauth/[a-zA-Z0-9_-]{6,128}\Z")
CLIENT_ID_PATTERN = re.compile(r"[A-Za-z0-9._~-]{8,128}\Z")


def redirect_allowed(client_id: str, redirect_uri: str,
                     static_client_id: str = "", static_redirect_uri: str = REDIRECT_STABLE) -> bool:
    if static_client_id and hmac.compare_digest(client_id.encode(), static_client_id.encode()):
        return redirect_uri == static_redirect_uri
    if client_id == CIMD_STABLE:
        return redirect_uri == REDIRECT_STABLE
    m = CIMD_BY_ID.fullmatch(client_id)
    return bool(m and redirect_uri == f"https://chatgpt.com/connector/oauth/{m.group(1)}")


def client_id_allowed(client_id: str, static_client_id: str = "") -> bool:
    return bool((static_client_id and hmac.compare_digest(client_id.encode(), static_client_id.encode()))
                or client_id == CIMD_STABLE or CIMD_BY_ID.fullmatch(client_id))


def secure_response(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def oauth_error(code: str, *, status: int = 400):
    return secure_response(JSONResponse({"error": code}, status_code=status))


async def read_form(request: Request) -> dict[str, str]:
    if request.headers.get("content-type", "").split(";", 1)[0].strip() != "application/x-www-form-urlencoded":
        raise ValueError("Expected form-encoded body")
    raw = await request.body()
    if len(raw) > FORM_MAX:
        raise ValueError("Form too large")
    parsed = parse_qs(raw.decode("utf-8", "strict"), strict_parsing=True, keep_blank_values=True)
    if any(len(values) != 1 for values in parsed.values()):
        raise ValueError("Duplicate parameter")
    return {key: values[0] for key, values in parsed.items()}


@dataclass(frozen=True)
class OAuthConfig:
    public_base: str
    login_password: str
    db_path: str
    static_client_id: str = ""
    static_redirect_uri: str = REDIRECT_STABLE
    extra_scopes: frozenset[str] = frozenset()
    scope_override: frozenset[str] | None = None
    principal: str = 'oauth:owner'

    @property
    def allowed_scopes(self):
        return self.scope_override if self.scope_override is not None else SCOPES | self.extra_scopes

    def __post_init__(self):
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+", self.public_base):
            raise ValueError("PUBLIC_BASE_URL must be https://your-host with no path or trailing slash")
        if len(self.login_password) < 32:
            raise ValueError("OAUTH_LOGIN_PASSWORD must be a high-entropy secret of 32+ characters")
        if self.static_client_id and not CLIENT_ID_PATTERN.fullmatch(self.static_client_id):
            raise ValueError("OAUTH_CLIENT_ID must be 8-128 URL-safe characters")
        if self.static_redirect_uri != REDIRECT_STABLE and not CALLBACK_BY_ID.fullmatch(self.static_redirect_uri):
            raise ValueError("OAUTH_REDIRECT_URI must be a supported ChatGPT redirect URI")

    @property
    def resource(self) -> str:
        return self.public_base + "/mcp"

    @property
    def prm_url(self) -> str:
        return self.public_base + "/.well-known/oauth-protected-resource"


class OAuthFlow:
    def __init__(self, cfg: OAuthConfig, *, token_prefix: str = ""):
        self.cfg = cfg
        self.token_prefix = token_prefix
        Path(cfg.db_path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS oauth_codes (
              digest TEXT PRIMARY KEY, client_id TEXT NOT NULL,
              redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL,
              scopes TEXT NOT NULL, resource TEXT NOT NULL, expires_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS oauth_access (
              digest TEXT PRIMARY KEY, scopes TEXT NOT NULL,
              resource TEXT NOT NULL, expires_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS oauth_refresh (
              digest TEXT PRIMARY KEY, client_id TEXT NOT NULL, scopes TEXT NOT NULL,
              resource TEXT NOT NULL, expires_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS oauth_access_clients (
              digest TEXT PRIMARY KEY REFERENCES oauth_access(digest) ON DELETE CASCADE,
              client_id TEXT NOT NULL);
            """)

    def connect(self):
        connection=sqlite3.connect(self.cfg.db_path, timeout=10, factory=ClosingConnection)
        connection.execute('PRAGMA foreign_keys=ON')
        return connection

    def principal_for(self, bearer: str | None) -> tuple[str, frozenset[str]] | None:
        if not bearer or len(bearer) > 256:
            return None
        with self.connect() as db:
            row = db.execute("SELECT scopes,resource,expires_at FROM oauth_access WHERE digest=?",
                             (digest(bearer),)).fetchone()
        if not row or row[1] != self.cfg.resource or row[2] <= time.time():
            return None
        return (self.cfg.principal, frozenset(row[0].split(" ")))

    def unauthorized(self, scopes: frozenset[str] | None = None):
        if scopes is None:
            scopes = self.cfg.allowed_scopes if self.cfg.scope_override is not None else SCOPES
        scope = " ".join(sorted(scopes))
        challenge = (f'Bearer resource_metadata="{self.cfg.prm_url}", '
                     f'scope="{scope}"')
        return JSONResponse({"error": "Unauthorized"}, status_code=401,
                            headers={"WWW-Authenticate": challenge, "Cache-Control": "no-store"})

    def new_token(self) -> str:
        return self.token_prefix + secrets.token_urlsafe(48)

    def register(self, app: FastAPI, *, family: OAuthFlow | None = None):
        cfg = self.cfg
        accounts = {"owner": self}
        supported_scopes = cfg.allowed_scopes
        default_scopes = SCOPES if cfg.scope_override is None else cfg.allowed_scopes - DOCUMENT_SCOPES
        family_media_options = (
            ('family_media_read', MEDIA_READ, '接收照片和语音'),
            ('family_media_reply', MEDIA_REPLY, '回复图片'),
            ('family_documents_read', DOCUMENT_READ, '接收微信发来的文档'),
            ('family_documents_reply', DOCUMENT_REPLY, '回传本轮生成的文档'),
        )
        if family is not None:
            other = family.cfg
            family_scopes = CHAT_SCOPES | DOCUMENT_SCOPES | {MEDIA_READ, MEDIA_REPLY}
            if (self.token_prefix or cfg.principal != 'oauth:owner' or other.principal == cfg.principal
                    or cfg.resource != other.resource or Path(cfg.db_path).resolve() == Path(other.db_path).resolve()
                    or cfg.login_password == other.login_password or family.token_prefix != FAMILY_OAUTH_PREFIX
                    or cfg.static_client_id != other.static_client_id or cfg.static_redirect_uri != other.static_redirect_uri
                    or not CHAT_SCOPES <= other.allowed_scopes <= family_scopes):
                raise ValueError('invalid_shared_resource_family_oauth')
            accounts["family"] = family
            supported_scopes = supported_scopes | other.allowed_scopes

        @app.get("/.well-known/oauth-protected-resource")
        @app.get("/.well-known/oauth-protected-resource/mcp")
        def prm():
            return {"resource": cfg.resource,
                    "authorization_servers": [cfg.public_base],
                    "scopes_supported": sorted(supported_scopes),
                    "bearer_methods_supported": ["header"]}

        # RFC 8414 OAuth discovery compatibility path; this does NOT enable OIDC.
        @app.get("/.well-known/openid-configuration")
        @app.get("/.well-known/oauth-authorization-server")
        def auth_meta():
            return {
                "issuer": cfg.public_base,
                "authorization_endpoint": cfg.public_base + "/oauth/authorize",
                "token_endpoint": cfg.public_base + "/oauth/token",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none"],
                "code_challenge_methods_supported": ["S256"],
                "client_id_metadata_document_supported": False,
                "authorization_response_iss_parameter_supported": True,
                "scopes_supported": sorted(supported_scopes),
            }

        def check_auth_args(args: dict[str, str]):
            client_id = args.get("client_id", "")
            redirect_uri = args.get("redirect_uri", "")
            challenge = args.get("code_challenge", "")
            method = args.get("code_challenge_method", "")
            resource = args.get("resource", "")
            state = args.get("state", "")
            scope = args.get("scope", " ".join(sorted(default_scopes)))
            if args.get("response_type") != "code" or not redirect_allowed(
                client_id, redirect_uri, cfg.static_client_id, cfg.static_redirect_uri
            ):
                raise ValueError("Invalid registered OAuth client or redirect URI")
            if method != "S256" or not PKCE_PATTERN.fullmatch(challenge):
                raise ValueError("S256 PKCE required")
            if resource != cfg.resource:
                raise ValueError("Invalid OAuth resource")
            if not 1 <= len(state) <= 1024:
                raise ValueError("OAuth state required")
            requested = frozenset(scope.split(" "))
            if not requested <= supported_scopes:
                raise ValueError("Unknown scope")
            return client_id, redirect_uri, challenge, resource, state, requested

        def family_grant_scopes(args: dict[str, str], allowed: frozenset[str]) -> frozenset[str]:
            # Choosing the family account consents to its text scopes even when
            # the client's saved scope list only contains the original QQ scopes.
            if args.get('family_media_choices') == '1':
                selected = frozenset(scope for field, scope, _ in family_media_options if args.get(field) == '1')
                return CHAT_SCOPES | (selected & allowed)
            if 'scope' not in args:
                return allowed - DOCUMENT_SCOPES
            return CHAT_SCOPES | (frozenset(args['scope'].split(' ')) & allowed)

        def authorize_html(args: dict[str, str], *, bad_password: bool = False):
            heading = '允许原 Ruby 访问绑定的微信私聊？' if cfg.scope_override is not None else '允许 ChatGPT dot 访问模拟 QQ 消息？'
            title = '授权 Dot 微信 MCP' if cfg.scope_override is not None else '授权 Dot QQ MCP'
            description = ('微信文字、附件、设备查询和 Codex 任务分别依照下列权限及服务器的主人配置开放。'
                           if cfg.scope_override is not None else '仅限你自己配置的私有 MCP 服务。授权后可以读取模拟聊天并向模拟发件箱写入回复。')
            if cfg.principal != 'oauth:owner':
                heading = '允许原 Ruby 处理这位已绑定家人的微信私聊？'
                title = '授权微信家人连接'
                description = '此连接的授权范围适用于已核验的家人微信私聊。'
            hidden = "\n".join(
                f'<input type="hidden" name="{html.escape(k, quote=True)}" value="{html.escape(v, quote=True)}">'
                for k, v in args.items() if k in {"response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "resource", "state", "scope"})
            account_html = ''
            media_html = ''
            owner_scope = args.get('scope') or ' '.join(sorted(default_scopes))
            scope_html = f'<p><strong>申请权限</strong> {html.escape(owner_scope)}</p>'
            if family is not None:
                title, heading = '授权 Dot4QQ', '选择要连接的 Dot4QQ 账号'
                description = '主人账号按本次申请授权。家人账号授权微信文字收发，附件权限按勾选项授予。'
                selected = args.get('dot4qq_account', 'owner')
                owner_checked = ' checked' if selected != 'family' else ''
                family_checked = ' checked' if selected == 'family' else ''
                account_html = ('<fieldset><legend>连接账号</legend>'
                                f'<label><input type="radio" name="dot4qq_account" value="owner"{owner_checked}> 主人</label> '
                                f'<label><input type="radio" name="dot4qq_account" value="family"{family_checked}> 家人</label></fieldset>')
                owner_scope = ' '.join(scope for scope in owner_scope.split() if scope in cfg.allowed_scopes)
                family_scope = ' '.join(sorted(CHAT_SCOPES))
                scope_html = (f'<p><strong>主人授权范围</strong> {html.escape(owner_scope)}</p>'
                              f'<p><strong>家人授权范围</strong> {html.escape(family_scope)}</p>')
                allowed = family.cfg.allowed_scopes
                selected_scopes = family_grant_scopes(args, allowed) if 'scope' in args or bad_password else CHAT_SCOPES
                options = []
                for field, scope, label in family_media_options:
                    if scope in allowed:
                        checked = ' checked' if scope in selected_scopes else ''
                        options.append(f'<label><input type="checkbox" name="{field}" value="1"{checked}> {label}</label>')
                if options:
                    media_html = ('<fieldset><legend>家人微信可选权限</legend>'
                                  '<input type="hidden" name="family_media_choices" value="1">'
                                  + '<br>'.join(options) + '</fieldset>')
            error_html = '<p role="alert">该账号的授权密码不正确，请重试。</p>' if bad_password else ''
            doc = f'''<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>{title}</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{{font-family:system-ui,sans-serif;max-width:36rem;margin:8vh auto;padding:0 1rem;line-height:1.6}}
button,input{{padding:.7rem;margin:.3rem 0}}input{{width:98%;box-sizing:border-box}}
input[type=radio],input[type=checkbox]{{width:auto}}</style>
</head><body><h2>{heading}</h2>
<p>{description}</p>
{scope_html}
{error_html}<form method="post" action="/oauth/authorize">
{hidden}{account_html}{media_html}<label for="pass">所选账号的授权密码（在服务器私有配置中生成）</label>
<input id="pass" type="password" name="password" autocomplete="off" required>
<button type="submit">确认授权</button></form></body></html>'''
            res = HTMLResponse(doc)
            res.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://chatgpt.com; base-uri 'none'; frame-ancestors 'none'"
            res.headers["X-Frame-Options"] = "DENY"
            return secure_response(res)

        @app.get("/oauth/authorize")
        async def authorize_get(request: Request):
            args = dict(request.query_params)
            try:
                check_auth_args(args)
            except ValueError:
                return oauth_error("invalid_request")
            return authorize_html(args)

        @app.post("/oauth/authorize")
        async def authorize_post(request: Request):
            try:
                args = await read_form(request)
                client_id, redirect_uri, challenge, resource, state, requested = check_auth_args(args)
            except (ValueError, UnicodeDecodeError):
                return oauth_error("invalid_request")
            account = accounts.get(args.get('dot4qq_account', 'owner'))
            if account is None:
                return oauth_error("invalid_request")
            pwd = args.get("password", "")
            if not hmac.compare_digest(pwd.encode(), account.cfg.login_password.encode()):
                return authorize_html(args, bad_password=True)
            if account is not self:
                requested = family_grant_scopes(args, account.cfg.allowed_scopes)
            elif family is not None:
                # Discovery may combine scope requirements from both account catalogues.
                requested &= cfg.allowed_scopes
            if not requested or not requested <= account.cfg.allowed_scopes:
                return oauth_error("invalid_scope")
            scopes = " ".join(sorted(requested))
            code = account.new_token()
            with account.connect() as db:
                db.execute("INSERT INTO oauth_codes VALUES(?,?,?,?,?,?,?)",
                           (digest(code), client_id, redirect_uri, challenge, scopes, resource, time.time() + 300))
            # RFC 9207 issuer identification allows the stable ChatGPT redirect.
            url = redirect_uri + "?" + urlencode({"code": code, "state": state, "iss": cfg.public_base})
            return secure_response(RedirectResponse(url, status_code=303))

        @app.post("/oauth/token")
        async def token(request: Request):
            try:
                args = await read_form(request)
            except (ValueError, UnicodeDecodeError):
                return oauth_error("invalid_request")
            grant = args.get("grant_type")
            client_id = args.get("client_id", "")
            resource = args.get("resource", "")
            if grant not in ("authorization_code", "refresh_token") or resource != cfg.resource:
                return oauth_error("invalid_request")
            if not client_id_allowed(client_id, cfg.static_client_id):
                return oauth_error("invalid_client", status=401)
            credential = args.get("code" if grant == "authorization_code" else "refresh_token", "")
            account = family if family is not None and credential.startswith(FAMILY_OAUTH_PREFIX) else self
            if grant == "authorization_code":
                code = args.get("code", "")
                verifier = args.get("code_verifier", "")
                redirect_uri = args.get("redirect_uri", "")
                if not code or not PKCE_PATTERN.fullmatch(verifier):
                    return oauth_error("invalid_grant")
                with account.connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    row = db.execute("SELECT client_id,redirect_uri,challenge,scopes,resource,expires_at "
                                     "FROM oauth_codes WHERE digest=?", (digest(code),)).fetchone()
                    if not row or row[5] <= time.time() or row[0] != client_id or row[1] != redirect_uri or row[4] != resource:
                        return oauth_error("invalid_grant")
                    if not hmac.compare_digest(challenge_for(verifier), row[2]):
                        return oauth_error("invalid_grant")
                    db.execute("DELETE FROM oauth_codes WHERE digest=?", (digest(code),))
                    scopes = row[3]
                    access, refresh = account.new_token(), account.new_token()
                    now = time.time()
                    db.execute("INSERT INTO oauth_access VALUES(?,?,?,?)",
                               (digest(access), scopes, resource, now + 3600))
                    db.execute('INSERT INTO oauth_access_clients VALUES(?,?)',(digest(access),client_id))
                    db.execute("INSERT INTO oauth_refresh VALUES(?,?,?,?,?)",
                               (digest(refresh), client_id, scopes, resource, now + 30 * 86400))
            else:
                refresh_old = args.get("refresh_token", "")
                if not refresh_old:
                    return oauth_error("invalid_grant")
                with account.connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    row = db.execute("SELECT client_id,scopes,resource,expires_at FROM oauth_refresh WHERE digest=?",
                                     (digest(refresh_old),)).fetchone()
                    if not row or row[0] != client_id or row[2] != resource or row[3] <= time.time():
                        return oauth_error("invalid_grant")
                    db.execute("DELETE FROM oauth_refresh WHERE digest=?", (digest(refresh_old),))
                    scopes = row[1]
                    access, refresh = account.new_token(), account.new_token()
                    now = time.time()
                    db.execute("INSERT INTO oauth_access VALUES(?,?,?,?)",
                               (digest(access), scopes, resource, now + 3600))
                    db.execute('INSERT INTO oauth_access_clients VALUES(?,?)',(digest(access),client_id))
                    db.execute("INSERT INTO oauth_refresh VALUES(?,?,?,?,?)",
                               (digest(refresh), client_id, scopes, resource, now + 30 * 86400))
            return secure_response(JSONResponse({
                "access_token": access, "token_type": "Bearer", "expires_in": 3600,
                "refresh_token": refresh, "scope": scopes,
            }))
