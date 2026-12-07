"""Dot4QQ image/file ingestion helpers (safe, bounded, no local path reads).

This module is intentionally independent of the application's persistence and MCP
wire protocol. Non-image files are metadata only; actual supported image bytes are
validated by the existing /bridge/media endpoint.
"""
from __future__ import annotations

import asyncio
import io
import ipaddress
import re
import warnings
from pathlib import PurePosixPath
from urllib.parse import urljoin, urlsplit, urlunsplit

import aiohttp

MAX_UPLOAD = 10 * 1024 * 1024
MAX_DOWNLOAD = 32 * 1024 * 1024
MAX_PIXELS = 25_000_000
ALLOWED_IMAGE_EXT = frozenset({'.jpg', '.jpeg', '.jfif', '.png', '.gif', '.webp'})
TRUSTED_CDN_SUFFIXES = ('qpic.cn', 'qq.com')
TRUSTED_CDN_EXACT = frozenset({'multimedia.nt.qq.com.cn'})


class MediaInputError(ValueError):
    """Error with a safe-to-log reason code, never carrying signed URLs."""


def safe_filename(raw: object) -> str:
    if not isinstance(raw, str):
        return 'unnamed'
    value = raw.replace('\\', '/').split('/')[-1]
    value = ''.join(c for c in value if c.isprintable() and c not in '\r\n\t')
    return value[:120] or 'unnamed'


def image_file_extension(name: object) -> bool:
    return PurePosixPath(safe_filename(name).lower()).suffix in ALLOWED_IMAGE_EXT


def short_file_label(name: object, *, image=False) -> str:
    value = safe_filename(name).replace('[', '［').replace(']', '］')
    if image:
        return f'图片文件：{value}'[:120]
    return f'[收到文件：{value}；当前仅提供文件名，不支持读取非图片文件的内容]'[:180]


def validated_media_url(raw: object) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 8192:
        raise MediaInputError('invalid_url')
    try:
        p = urlsplit(raw)
        host = (p.hostname or '').lower().rstrip('.')
        port = p.port
    except ValueError as exc:
        raise MediaInputError('invalid_url_syntax') from exc
    if p.scheme not in ('http', 'https') or p.username or p.password or p.fragment:
        raise MediaInputError('url_scheme_or_credentials_forbidden')
    if port not in (None, 80, 443):
        raise MediaInputError('unexpected_media_port')
    if not host or len(host) > 255 or not re.fullmatch(r'[a-z0-9.-]+', host):
        raise MediaInputError('invalid_hostname')
    # No IP literals, localhost or wildcard domains. SSRF prevention is also
    # enforced by qq_wire.PublicResolver checking actual DNS results.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise MediaInputError('ip_literal_forbidden')
    allowed = host in TRUSTED_CDN_EXACT or any(
        host == suffix or host.endswith('.' + suffix)
        for suffix in TRUSTED_CDN_SUFFIXES
    )
    if not allowed:
        raise MediaInputError('qq_cdn_host_not_allowed')
    # Preserve signed query; never send it over cleartext HTTP.
    return urlunsplit(('https', host, p.path or '/', p.query, ''))


def media_host(raw: object) -> str:
    try:
        host = (urlsplit(raw).hostname or '').lower().rstrip('.')
        return host[:120] if re.fullmatch(r'[a-z0-9.-]{1,255}', host) else 'invalid'
    except (ValueError, TypeError):
        return 'invalid'


def get_action_url(ret: object) -> str:
    """Accept both raw OneBot data and {status, data:{url}} wrappers."""
    if not isinstance(ret, dict):
        return ''
    if ret.get('status') not in ('ok', None) or ret.get('retcode', 0) not in (0, None):
        return ''
    info = ret.get('data', ret)
    if not isinstance(info, dict):
        return ''
    url = info.get('url') or info.get('download_url') or ''
    return url if isinstance(url, str) and len(url) <= 8192 else ''


async def fetch_qq_image(session: aiohttp.ClientSession, raw_url: object, *, max_bytes=MAX_DOWNLOAD) -> bytes:
    if session is None:
        raise MediaInputError('media_session_unavailable')
    if max_bytes < 1 or max_bytes > MAX_DOWNLOAD:
        raise MediaInputError('invalid_download_limit')
    url = validated_media_url(raw_url)
    redirects = 0
    transient_tries = 0
    while True:
        try:
            async with session.get(
                url,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=15, sock_connect=5),
            ) as response:
                status = response.status
                if status in (301, 302, 303, 307, 308):
                    if redirects >= 2:
                        raise MediaInputError('too_many_redirects')
                    loc = response.headers.get('Location')
                    if not loc:
                        raise MediaInputError('redirect_missing_location')
                    # A redirect must remain in the same tightly restricted QQ-CDN allowlist.
                    url = validated_media_url(urljoin(url, loc))
                    redirects += 1
                    continue
                if status != 200:
                    raise MediaInputError(f'cdn_http_{status}')
                size = response.content_length
                if size is not None and size > max_bytes:
                    raise MediaInputError('source_exceeds_32mib')
                data = bytearray()
                async for chunk in response.content.iter_chunked(65536):
                    data.extend(chunk)
                    if len(data) > max_bytes:
                        raise MediaInputError('source_exceeds_32mib')
                if not data:
                    raise MediaInputError('empty_image')
                return bytes(data)
        except (aiohttp.ClientConnectionError, asyncio.TimeoutError) as exc:
            if transient_tries >= 1:
                raise MediaInputError('cdn_connection_or_timeout') from exc
            transient_tries += 1
            await asyncio.sleep(0.25)


def sniff_image_format(data: bytes) -> str:
    if data.startswith(b'\xff\xd8\xff'):
        return 'JPEG'
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'PNG'
    if data.startswith((b'GIF87a', b'GIF89a')):
        return 'GIF'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'WEBP'
    raise MediaInputError('content_not_supported_image')


def prepare_upload_image(data: bytes) -> tuple[bytes, bool, str]:
    """Return media bytes, was_recompressed, format. Keep MCP's 10 MiB cap.

    The existing backend verifies and prepares the preview again; this only
    reduces oversized images before sending them to that backend.
    """
    fmt = sniff_image_format(data)
    if len(data) <= MAX_UPLOAD:
        return data, False, fmt
    if len(data) > MAX_DOWNLOAD:
        raise MediaInputError('source_exceeds_32mib')
    try:
        from PIL import Image, ImageOps
    except ImportError as exc:
        raise MediaInputError('pillow_required_for_large_image') from exc
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as source:
                width, height = source.size
                if width < 1 or height < 1 or width * height > MAX_PIXELS:
                    raise MediaInputError('image_pixel_limit')
                source.seek(0)  # GIF/WebP: only the first frame for oversize files.
                pic = ImageOps.exif_transpose(source)
                pic.thumbnail((2500, 2500), Image.Resampling.LANCZOS)
                # Try an optimized lossless PNG first for oversized PNG screenshots.
                if fmt == 'PNG':
                    rgba = pic.convert('RGBA')
                    b = io.BytesIO()
                    rgba.save(b, format='PNG', optimize=True)
                    if b.tell() <= MAX_UPLOAD:
                        return b.getvalue(), True, 'PNG'
                rgba = pic.convert('RGBA')
                rgb = Image.new('RGB', rgba.size, 'white')
                rgb.paste(rgba, mask=rgba.getchannel('A'))
                for longest in (2500, 2000, 1600, 1280, 1024):
                    rgb.thumbnail((longest, longest), Image.Resampling.LANCZOS)
                    for quality in (88, 78, 65):
                        b = io.BytesIO()
                        rgb.save(b, format='JPEG', quality=quality, optimize=True)
                        if b.tell() <= MAX_UPLOAD:
                            return b.getvalue(), True, 'JPEG'
                raise MediaInputError('image_compression_failed')
    except (OSError, SyntaxError, Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise MediaInputError('invalid_or_unsafe_image') from exc


def failure_code(exc: BaseException) -> str:
    if isinstance(exc, MediaInputError):
        return str(exc)[:90]
    # Don't log arbitrary exception messages: they can contain a signed URL.
    if isinstance(exc, asyncio.TimeoutError):
        return 'timeout'
    if isinstance(exc, aiohttp.ClientSSLError):
        return 'tls_error'
    if isinstance(exc, aiohttp.ClientError):
        return 'aiohttp_' + type(exc).__name__[:48]
    return type(exc).__name__[:64]
