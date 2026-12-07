"""Private signed webhook transport, v0.4.1 latency patch.

Never changes the webhook URL, signed payload, auth, target allowlist, or
redirect policy. A bounded, one-off transport reconnect is permitted ONLY for
connection-establishment errors (before an HTTP response is received). The
same webhook-id is used on the retry; remote receivers must still deduplicate.
"""
from __future__ import annotations

import asyncio
import json
import os
import random
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import aiohttp


def retry_delay(attempt: int, status: int = 0, retry_after: float = 0) -> float:
    base = min(300, 2 ** max(0, attempt - 1))
    return max(base * random.uniform(0.9, 1.1), min(3600, max(0, retry_after)))


def trace(stage: str, **fields):
    # Only caller-specified IDs/durations/statuses, never secrets or message bodies.
    print("[DOT4QQ-PERF] " + json.dumps({"ts": datetime.now(timezone.utc).isoformat(),
          "stage": stage, **fields}, ensure_ascii=False, separators=(",", ":")), flush=True)


def _timeout_setting(name: str, default: float, minimum: float, maximum: float) -> float:
    raw = os.getenv(name, "").strip()
    try:
        value = default if not raw else float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be in [{minimum}, {maximum}]")
    return value


class Sender:
    def __init__(self):
        self._session = None
        self._proxy = None
        self.retry_after = {}  # (subscription_id, event_id) -> Retry-After seconds
        # Shorter connection failure detection does not affect dot's task startup.
        self.total_timeout = _timeout_setting("DOT4QQ_WEBHOOK_TOTAL_TIMEOUT", 8.0, 2.0, 30.0)
        self.connect_timeout = _timeout_setting("DOT4QQ_WEBHOOK_CONNECT_TIMEOUT", 3.0, 0.5, 15.0)
        self.connect_timeout = min(self.connect_timeout, self.total_timeout)
        self.fast_retry = os.getenv("DOT4QQ_WEBHOOK_FAST_RETRY", "1") == "1"
        self.keepalive_seconds = _timeout_setting('DOT4QQ_WEBHOOK_KEEPALIVE_SECONDS',25.0,1.0,300.0)

    def _proxy_for(self, url):
        from .service import validate_url
        validate_url(url, frozenset())
        proxy = os.getenv("DOT4QQ_WEBHOOK_PROXY", "").strip() or None
        if proxy:
            p = urlsplit(proxy)
            if (p.scheme != "http" or not p.hostname or p.username or p.password or p.query
                    or p.fragment or p.path not in ("", "/") or p.port is None):
                raise ValueError("Invalid operator-configured HTTP proxy")
            if (urlsplit(url).hostname or "").lower().rstrip(".") != "connectors.api.openai.com":
                raise ValueError("Proxy allowed only for OpenAI callback host")
        return proxy

    def _connector(self, proxy):
        from .service import PublicDNSResolver
        resolver = aiohttp.resolver.DefaultResolver() if proxy else PublicDNSResolver()
        return aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False,
                                    force_close=False, keepalive_timeout=self.keepalive_seconds,
                                    limit=8, limit_per_host=4)

    def _trace_config(self):
        config = aiohttp.TraceConfig()
        async def connection_start(_session, context, _params):
            context.trace_request_ctx.update(connection_reused=False,connection_started=time.monotonic())
        async def connection_end(_session, context, _params):
            values=context.trace_request_ctx
            values['connection_ms']=round((time.monotonic()-values.pop('connection_started'))*1000,1)
        async def connection_reused(_session, context, _params):
            context.trace_request_ctx.update(connection_reused=True,connection_ms=0.0)
        async def dns_start(_session, context, _params):
            context.trace_request_ctx['dns_started']=time.monotonic()
        async def dns_end(_session, context, _params):
            values=context.trace_request_ctx
            values['dns_ms']=round((time.monotonic()-values.pop('dns_started'))*1000,1)
        config.on_connection_create_start.append(connection_start)
        config.on_connection_create_end.append(connection_end)
        config.on_connection_reuseconn.append(connection_reused)
        config.on_dns_resolvehost_start.append(dns_start)
        config.on_dns_resolvehost_end.append(dns_end)
        return config

    def _timeout(self):
        return aiohttp.ClientTimeout(total=self.total_timeout, sock_connect=self.connect_timeout)

    async def session(self, proxy):
        if self._session is not None and (self._session.closed or self._proxy != proxy):
            await self.aclose()
        if self._session is None:
            self._proxy = proxy
            self._session = aiohttp.ClientSession(connector=self._connector(proxy),
                trust_env=False, cookie_jar=aiohttp.DummyCookieJar(),
                timeout=self._timeout(), headers={"User-Agent": "Dot4QQ/0.4.1 webhook"},
                trace_configs=[self._trace_config()])
        return self._session

    async def _send_once(self, session, proxy, url, headers, body, event, sub_id, msg_id, phase):
        started = time.monotonic()
        network={'connection_reused':None}
        try:
            async with session.post(url, data=body, headers=headers, allow_redirects=False,
                                    proxy=proxy,trace_request_ctx=network) as response:
                raw = await response.content.read(8192)
                retry = response.headers.get("Retry-After", "")
                try:
                    seconds = float(retry)
                except ValueError:
                    try:
                        seconds = parsedate_to_datetime(retry).timestamp() - time.time()
                    except (ValueError, TypeError, OverflowError):
                        seconds = 0
                if seconds > 0 and event.get("type") != "verification":
                    if len(self.retry_after) > 128:
                        self.retry_after.clear()
                    self.retry_after[(sub_id, msg_id)] = min(3600, seconds)
                trace("webhook_response", event_id=msg_id, subscription_id=sub_id,
                      status=response.status, elapsed_ms=round((time.monotonic()-started)*1000, 1),
                      phase=phase, proxy=bool(proxy), cf_ray=response.headers.get("CF-Ray", "")[:80],
                      connection_reused=network['connection_reused'],connection_ms=network.get('connection_ms'),dns_ms=network.get('dns_ms'))
                return response.status, raw
        except Exception as exc:
            trace("webhook_connect_error", event_id=msg_id, subscription_id=sub_id,
                  error=type(exc).__name__, errno=getattr(getattr(exc, "os_error", None), "errno", None),
                  elapsed_ms=round((time.monotonic()-started)*1000, 1), phase=phase,
                  proxy=bool(proxy),connection_reused=network['connection_reused'],
                  connection_ms=network.get('connection_ms'),dns_ms=network.get('dns_ms'))
            raise

    async def post(self, url, secret, sub_id, msg_id, event):
        from .service import dumps, signature, MAX_EVENT_BYTES
        proxy = self._proxy_for(url)
        body = dumps(event)
        if len(body) > MAX_EVENT_BYTES:
            raise ValueError("Event payload too large")
        stamp = str(int(time.time()))
        # Identical body/id/signature on an immediate reconnect. No unsafe
        # replay for timeouts, broken TLS, 4xx/5xx, or ambiguous disconnects.
        headers = {"Content-Type": "application/json", "webhook-id": msg_id,
            "webhook-timestamp": stamp, "webhook-signature": signature(secret, msg_id, stamp, body),
            "X-MCP-Subscription-Id": sub_id}
        self.retry_after.pop((sub_id, msg_id), None)
        session = await self.session(proxy)
        try:
            return await self._send_once(session, proxy, url, headers, body, event, sub_id, msg_id, "initial")
        except aiohttp.ClientConnectorError as exc:
            if (not self.fast_retry or isinstance(exc, aiohttp.ClientSSLError)):
                raise
            trace("webhook_fast_reconnect", event_id=msg_id, subscription_id=sub_id,
                  error=type(exc).__name__, proxy=bool(proxy))
            # A fresh, short-lived connector isolates recovery from concurrent
            # deliveries using the pooled session; it is never made global.
            await asyncio.sleep(0.15)
            async with aiohttp.ClientSession(connector=self._connector(proxy),
                    trust_env=False, cookie_jar=aiohttp.DummyCookieJar(),
                    timeout=self._timeout(),
                    headers={"User-Agent": "Dot4QQ/0.4.1 webhook"},trace_configs=[self._trace_config()]) as recovery:
                return await self._send_once(recovery, proxy, url, headers, body, event, sub_id, msg_id,
                                             "fast_reconnect")

    async def aclose(self):
        if self._session is not None:
            await self._session.close()
            self._session = None
        self.retry_after.clear()
