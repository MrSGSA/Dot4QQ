"""Read native Weixin components and prepare native outbound media items."""
from __future__ import annotations

import base64
import os
import stat
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import url2pathname

from .permissions import MAX_ATTACHMENTS, MAX_MEDIA_BYTES, decode_media, safe_media_name

ITEM_KINDS = {2: 'image', 3: 'voice', 4: 'file'}
PREFIXES = {'image': ('weixin_oc_img_',), 'file': ('weixin_oc_file_',),
            'voice': ('weixin_oc_voice_', 'media_audio_')}


def read_native_file(value, directory, kind, remaining):
    if not isinstance(value, str):
        raise ValueError('missing_weixin_adapter_media_file')
    if value.startswith('file://'):
        uri = urlsplit(value)
        if uri.netloc or uri.query or uri.fragment:
            raise ValueError('invalid_weixin_media_path')
        value = url2pathname(uri.path)
    path = Path(value)
    if (not path.is_absolute() or path.is_symlink() or path.parent.resolve() != directory.resolve()
            or not path.name.startswith(PREFIXES[kind]) or remaining <= 0):
        raise ValueError('invalid_weixin_media_path')
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
                 | getattr(os, 'O_BINARY', 0))
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= remaining:
            raise ValueError('invalid_weixin_media_size')
        raw = stream.read(remaining + 1)
    if not 1 <= len(raw) <= remaining:
        raise ValueError('invalid_weixin_media_size')
    return raw, path.suffix.lower()


def received_attachments(items, components, permissions, *, host):
    if not items:
        return []
    kinds = [ITEM_KINDS[item['type']] for item in items]
    if len(kinds) > MAX_ATTACHMENTS or not set(kinds) <= permissions.receive:
        raise ValueError('weixin_media_receive_denied')

    native = host.message_components()
    File, Image, Record = native.File, native.Image, native.Record

    transcript = [item.get('voice_item', {}).get('text') for item in items if item['type'] == 3]
    use_transcript = bool(transcript) and all(isinstance(t, str) and t.strip() for t in transcript)
    directory = host.media_directory()
    attachments = []
    remaining = MAX_MEDIA_BYTES
    for part in components:
        if isinstance(part, Image):
            kind = 'image'
        elif isinstance(part, File):
            kind = 'file'
        elif isinstance(part, Record) and not use_transcript:
            kind = 'voice'
        else:
            continue
        if kind not in kinds:
            raise ValueError('unexpected_weixin_media_component')
        raw, suffix = read_native_file(part.file, directory, kind, remaining)
        name = part.name if kind == 'file' else ('photo' if kind == 'image' else 'voice') + suffix
        attachments.append((kind, safe_media_name(name), raw))
        remaining -= len(raw)
    if use_transcript:
        for spoken in transcript:
            raw = spoken.encode('utf-8')
            if len(raw) > min(16000, remaining):
                raise ValueError('weixin_voice_transcript_too_long')
            attachments.append(('voice', 'voice-transcript.txt', raw))
            remaining -= len(raw)
    if Counter(kind for kind, _, _ in attachments) != Counter(kinds):
        raise ValueError('weixin_adapter_media_missing')
    return [{'kind': kind, 'name': name, 'data': base64.b64encode(raw).decode()} for kind, name, raw in attachments]


def checked_outbound(attachments, permissions):
    if not isinstance(attachments, list) or not 1 <= len(attachments) <= MAX_ATTACHMENTS:
        raise ValueError('invalid_weixin_attachment_count')
    blobs = [decode_media(item) for item in attachments]
    if sum(len(raw) for _, _, raw in blobs) > MAX_MEDIA_BYTES or any(kind not in permissions.send for kind, _, _ in blobs):
        raise ValueError('weixin_media_send_denied')
    return blobs


async def prepare_outbound_items(platform, user_id, blobs):
    items = []
    with tempfile.TemporaryDirectory(prefix='dot4qq-weixin-') as directory:
        for index, (kind, name, raw) in enumerate(blobs):
            path = Path(directory) / (str(index) + Path(name).suffix)
            path.write_bytes(raw)
            upload_type, item_type = ((platform.IMAGE_UPLOAD_TYPE, platform.IMAGE_ITEM_TYPE) if kind == 'image'
                                      else (platform.FILE_UPLOAD_TYPE, platform.FILE_ITEM_TYPE))
            item = await platform._prepare_media_item(user_id, path, upload_type, item_type, name)
            if not isinstance(item, dict) or item.get('type') != item_type:
                raise ValueError('invalid_weixin_media_upload_response')
            items.append(item)
    return items
