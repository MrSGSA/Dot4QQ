"""Default-off text ingestion; downloads only authenticated QQ attachment URLs.

No input filename is opened as a local path. Reuse the current CDN allowlist,
public DNS resolver, HTTPS upgrade and per-hop redirect checks.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
from pathlib import PurePosixPath
from urllib.parse import parse_qs, urlsplit, urlunsplit

import aiohttp
from yarl import URL

from .qq_media_fix import MediaInputError, fetch_qq_image, get_action_url, safe_filename

MAX_TEXT_BYTES = 1024 * 1024
PRIVATE_FILE_TLS_HOST = 'multimedia.nt.qq.com.cn'
TEXT_EXTENSIONS = frozenset({
    '.txt', '.md', '.py', '.js', '.ts', '.tsx', '.jsx', '.json', '.yaml', '.yml',
    '.toml', '.ini', '.cfg', '.csv', '.html', '.css', '.sql', '.rs', '.go', '.c',
    '.cpp', '.h', '.sh', '.ps1', '.java', '.xml',
})


def text_file_supported(name):
    return PurePosixPath(safe_filename(name).lower()).suffix in TEXT_EXTENSIONS


def ip_file_url(raw):
    try:
        ipaddress.ip_address(urlsplit(raw).hostname or '')
        return True
    except ValueError:
        return False


def private_file_https_url(raw):
    """Only the observed QQ ASN private-file endpoint; never a generic IP URL."""
    try:
        if (not isinstance(raw, str) or not 1 <= len(raw) <= 8192
                or any(ord(c) < 33 or ord(c) == 127 for c in raw)):
            raise ValueError
        u = urlsplit(raw)
        ip = ipaddress.ip_address(u.hostname or '')
        if (ip.version != 4 or not ip.is_global or ip.is_multicast or ip.is_reserved
                or u.scheme not in ('http', 'https') or u.username or u.password or u.fragment
                or u.port not in (None, 80 if u.scheme == 'http' else 443)
                or not u.path.startswith('/asn.com/') or not parse_qs(u.query).get('rkey')):
            raise ValueError
    except ValueError as exc:
        raise MediaInputError('unsupported_private_file_url') from exc
    # Retain the returned edge IP: switching to the domain's DNS edge can return
    # HTTP 400 for a valid ticket. TLS authenticates the fixed QQ hostname below.
    return URL(urlunsplit(('https', str(ip), u.path, u.query, '')), encoded=True)


async def fetch_private_file_text(session, raw_url):
    """Caller must obtain raw_url from authenticated get_private_file_url.

    Verify the QQ certificate with a fixed SNI/Host, keep HTTPS, reject every
    redirect, and retain the text byte bound. No HTTP or unverified TLS fallback.
    """
    url = private_file_https_url(raw_url)
    if session is None:
        raise MediaInputError('media_session_unavailable')
    try:
        async with session.get(url, headers={'Host': PRIVATE_FILE_TLS_HOST},
                server_hostname=PRIVATE_FILE_TLS_HOST, ssl=True, allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=15, sock_connect=5)) as response:
            if 300 <= response.status < 400:
                raise MediaInputError('private_file_redirect_rejected')
            if response.status != 200:
                raise MediaInputError(f'private_file_https_http_{response.status}')
            if response.content_length is not None and response.content_length > MAX_TEXT_BYTES:
                raise MediaInputError('text_file_size_exceeded')
            data = bytearray()
            async for chunk in response.content.iter_chunked(65536):
                data.extend(chunk)
                if len(data) > MAX_TEXT_BYTES:
                    raise MediaInputError('text_file_size_exceeded')
            if not data:
                raise MediaInputError('empty_text_file')
            return bytes(data)
    except (aiohttp.ClientConnectionError, asyncio.TimeoutError) as exc:
        raise MediaInputError('private_file_https_unavailable') from exc


async def import_text_file(bridge, session, row, data):
    filename = safe_filename(data.get('name') or data.get('file') or data.get('file_name') or '')
    if not text_file_supported(filename):
        raise MediaInputError('unsupported_text_filename')
    size = data.get('file_size', 0)
    if type(size) is not int or size < 0 or size > MAX_TEXT_BYTES:
        raise MediaInputError('text_file_size_exceeded')
    source_id = data.get('file_id') or ''
    if not isinstance(source_id, str) or not 1 <= len(source_id) <= 256:
        raise MediaInputError('file_id_missing')
    url = data.get('url') if isinstance(data.get('url'), str) else ''
    ip_endpoint = ip_file_url(url)
    if ip_endpoint:
        private_file_https_url(url)  # Reject private IPs and unrelated endpoints before any action.
    if not url or ip_endpoint:
        bot = await bridge._bot()
        if bot is None:
            raise MediaInputError('qq_client_unavailable')
        # Existing current-version action; no upload API inferred from this.
        response = await asyncio.wait_for(bot.call_action(
            'get_private_file_url', file_id=source_id, user_id=bridge.qq_owner), timeout=8)
        url = get_action_url(response)
        if not url:
            raise MediaInputError('qq_api_file_url_unavailable')
        # IP URLs are accepted only from this authenticated action, never from
        # an arbitrary inbound URL or file contents.
        ip_endpoint = ip_file_url(url)
    content = (await fetch_private_file_text(bridge._media_session, url) if ip_endpoint else
               await fetch_qq_image(bridge._media_session, url, max_bytes=MAX_TEXT_BYTES))
    info = await bridge._json(session, 'POST', '/bridge/artifacts/text', {
        'message_id': row['message_id'], 'source_id': source_id, 'filename': filename,
        'content_base64': base64.b64encode(content).decode('ascii'),
    })
    aid = info.get('artifact_id') if isinstance(info, dict) else None
    if not isinstance(aid, str) or len(aid) != 41 or not aid.startswith('artifact_') or any(
            c not in '0123456789abcdef' for c in aid[9:]):
        raise MediaInputError('invalid_artifact_upload_response')
    return {'type': 'artifact', 'artifact_id': aid, 'label': filename}
