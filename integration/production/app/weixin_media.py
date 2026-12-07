"""Private media records and previews, owned by one Weixin inbound message or turn."""
from __future__ import annotations

import base64
import hashlib
import io
import re
import secrets
import time
import wave
import zipfile
from pathlib import PurePosixPath
from xml.etree import ElementTree as ET

from PIL import Image

from dot4qq_core.result_files import ResultDownloader
from dot4qq_core.result_formats import result_mime, validate_result
from dot4qq_core.weixin_permissions import MAX_ATTACHMENTS, MAX_MEDIA_BYTES, decode_media, safe_media_name

FILE_KINDS = {'.png': 'image', '.jpg': 'image', '.jpeg': 'image', '.docx': 'file', '.pptx': 'file',
              '.md': 'file', '.txt': 'file', '.wav': 'voice'}
VOICE_TRANSCRIPT = 'voice-transcript.txt'
MEDIA_STORAGE_BYTES = 64 * 1024 * 1024
MEDIA_RETENTION_SECONDS = 24 * 60 * 60
SOURCE_FILENAME = re.compile(r'ppt/slides/slide([1-9][0-9]*)\.xml\Z')
MAX_PREVIEW_CHARS = 16000


def kind_for_filename(name):
    suffix = PurePosixPath(safe_media_name(name)).suffix.lower()
    if suffix not in FILE_KINDS:
        raise ValueError('unsupported_weixin_media_format')
    return FILE_KINDS[suffix]


def inspect_media(kind, name, raw, *, incoming=False):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_MEDIA_BYTES:
        raise ValueError('invalid_weixin_media_size')
    if incoming and kind == 'voice' and name == VOICE_TRANSCRIPT:
        validate_result(name, raw)
        return 'text/plain'
    if kind_for_filename(name) != kind:
        raise ValueError('weixin_media_type_mismatch')
    suffix = PurePosixPath(name).suffix.lower()
    if kind == 'image':
        expected = 'PNG' if suffix == '.png' else 'JPEG'
        try:
            with Image.open(io.BytesIO(raw), formats=[expected]) as image:
                if image.width * image.height > 16000000:
                    raise ValueError('weixin_image_dimensions_exceeded')
                image.load()
        except (OSError, Image.DecompressionBombError) as exc:
            raise ValueError('invalid_weixin_image') from exc
        return 'image/png' if expected == 'PNG' else 'image/jpeg'
    if kind == 'voice':
        try:
            with wave.open(io.BytesIO(raw), 'rb') as audio:
                size = audio.getnframes() * audio.getnchannels() * audio.getsampwidth()
                if (audio.getnchannels() not in (1, 2) or audio.getsampwidth() not in (1, 2, 3, 4)
                        or not 8000 <= audio.getframerate() <= 48000 or not 0 < size <= len(raw)
                        or len(audio.readframes(audio.getnframes())) != size):
                    raise ValueError('unsupported_weixin_wav')
        except (wave.Error, EOFError) as exc:
            raise ValueError('invalid_weixin_wav') from exc
        return 'audio/wav'
    validate_result(name, raw)
    return result_mime(name)


def office_text(name, raw):
    suffix = PurePosixPath(name).suffix.lower()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        if suffix == '.docx':
            paths = ['word/document.xml']
            ns = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
        else:
            slides = ((int(m[1]), member) for member in archive.namelist() if (m := SOURCE_FILENAME.fullmatch(member)))
            paths = [member for _, member in sorted(slides)]
            ns = '{http://schemas.openxmlformats.org/drawingml/2006/main}'
        paragraphs = []
        for path in paths:
            for paragraph in ET.fromstring(archive.read(path)).iter(ns + 'p'):
                line = ''.join(t.text or '' for t in paragraph.iter(ns + 't'))
                if line:
                    paragraphs.append(line)
        return '\n'.join(paragraphs)


class WeixinMedia:
    def __init__(self, db):
        self.downloader = ResultDownloader({'files.oaiusercontent.com'}, allow_openai_regional_hosts=True)
        with db.connect() as c:
            c.executescript('''
                CREATE TABLE IF NOT EXISTS wx_media (
                    id TEXT PRIMARY KEY, incoming_id TEXT REFERENCES wx_incoming(id),
                    turn_id TEXT REFERENCES wx_turns(id), reply_id TEXT REFERENCES wx_replies(id), reply_order INTEGER,
                    request_id TEXT, reference_hash TEXT, kind TEXT NOT NULL, filename TEXT NOT NULL,
                    mime TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, data BLOB,
                    created_at REAL NOT NULL, UNIQUE(turn_id,request_id),
                    CHECK((incoming_id IS NULL) != (turn_id IS NULL)));
                CREATE TABLE IF NOT EXISTS wx_media_send_grants (
                    reply_id TEXT PRIMARY KEY REFERENCES wx_replies(id), token_digest TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS wx_media_incoming ON wx_media(incoming_id);
                CREATE INDEX IF NOT EXISTS wx_media_reply ON wx_media(reply_id);
            ''')

    @staticmethod
    def received(items, permissions):
        if not isinstance(items, list) or not 1 <= len(items) <= MAX_ATTACHMENTS:
            raise ValueError('invalid_weixin_attachment_count')
        blobs = [decode_media(item) for item in items]
        if sum(len(raw) for _, _, raw in blobs) > MAX_MEDIA_BYTES:
            raise ValueError('weixin_attachments_too_large')
        validated = []
        for kind, name, raw in blobs:
            if kind not in permissions.receive:
                raise ValueError('weixin_media_receive_denied')
            validated.append((kind, name, raw, inspect_media(kind, name, raw, incoming=True)))
        return validated

    @staticmethod
    def view(row):
        return {'attachment_id': row['id'], 'kind': row['kind'], 'filename': row['filename'],
                'mime_type': row['mime'], 'size': row['size'], 'sha256': row['sha256']}

    @staticmethod
    def make_room(c, size):
        c.execute("""UPDATE wx_media SET data=NULL WHERE data IS NOT NULL AND created_at<?
            AND (reply_id IS NULL OR reply_id NOT IN (SELECT id FROM wx_replies WHERE state IN ('queued','sending')))""",
            (time.time() - MEDIA_RETENTION_SECONDS,))
        used = c.execute('SELECT COALESCE(SUM(size),0) FROM wx_media WHERE data IS NOT NULL').fetchone()[0]
        if used + size > MEDIA_STORAGE_BYTES:
            raise ValueError('weixin_media_storage_full')

    def insert(self, c, blob, *, incoming_id=None, turn_id=None, request_id=None, reference_hash=None):
        kind, name, raw, mime = blob
        self.make_room(c, len(raw))
        media_id = 'wxfile_' + secrets.token_hex(16)
        c.execute('INSERT INTO wx_media VALUES(?,?,?,NULL,NULL,?,?,?,?,?,?,?,?,?)',
                  (media_id, incoming_id, turn_id, request_id, reference_hash, kind, name, mime, len(raw),
                   hashlib.sha256(raw).hexdigest(), raw, time.time()))
        return self.view(c.execute('SELECT * FROM wx_media WHERE id=?', (media_id,)).fetchone())

    def describe(self, c, incoming_id, permissions):
        rows = c.execute('SELECT id,kind,filename,mime,size,sha256 FROM wx_media WHERE incoming_id=? ORDER BY rowid',
                         (incoming_id,)).fetchall()
        return [self.view(row) for row in rows if row['kind'] in permissions.receive]

    def read(self, c, turn, attachment_id, permissions, offset):
        row = c.execute('SELECT * FROM wx_media WHERE id=? AND incoming_id=?', (attachment_id, turn['incoming_id'])).fetchone()
        if not row or row['kind'] not in permissions.receive:
            raise ValueError('weixin_attachment_not_authorized')
        if row['data'] is None or row['created_at'] + MEDIA_RETENTION_SECONDS <= time.time():
            raise ValueError('weixin_attachment_expired')
        media = self.view(row) | {'untrusted_content': True}
        mime, raw = row['mime'], row['data']
        if mime.startswith(('image/', 'audio/')):
            if offset != 0:
                raise ValueError('weixin_media_text_offset_only')
            media['_content'] = [{'type': mime.split('/')[0], 'mimeType': mime, 'data': base64.b64encode(raw).decode()}]
        else:
            text = raw.decode('utf-8-sig') if mime.startswith('text/') else office_text(row['filename'], raw)
            end = offset + MAX_PREVIEW_CHARS
            media.update(text=text[offset:end], next_offset=end if end < len(text) else None)
        return media

    def previous_import(self, c, turn_id, request_id, reference_hash):
        row = c.execute('SELECT * FROM wx_media WHERE turn_id=? AND request_id=?', (turn_id, request_id)).fetchone()
        if row and row['reference_hash'] != reference_hash:
            raise ValueError('weixin_attachment_request_conflict')
        return self.view(row) | {'replayed': True} if row else None

    @staticmethod
    def for_commit(c, turn_id, attachment_ids, permissions):
        if (not isinstance(attachment_ids, list) or not 1 <= len(attachment_ids) <= MAX_ATTACHMENTS
                or any(not isinstance(v, str) for v in attachment_ids) or len(set(attachment_ids)) != len(attachment_ids)):
            raise ValueError('invalid_weixin_attachment_ids')
        rows = [c.execute('SELECT * FROM wx_media WHERE id=? AND turn_id=?', (v, turn_id)).fetchone() for v in attachment_ids]
        if any(not row or row['reply_id'] or row['data'] is None or row['kind'] not in permissions.send
               or row['created_at'] + MEDIA_RETENTION_SECONDS <= time.time() for row in rows):
            raise ValueError('weixin_attachment_send_denied')
        if sum(row['size'] for row in rows) > MAX_MEDIA_BYTES:
            raise ValueError('weixin_attachments_too_large')
        return rows

    @staticmethod
    def for_delivery(c, reply_id, permissions):
        rows = c.execute('SELECT * FROM wx_media WHERE reply_id=? ORDER BY reply_order', (reply_id,)).fetchall()
        if any(row['data'] is None or row['kind'] not in permissions.send for row in rows):
            raise ValueError('weixin_attachment_send_denied')
        return [{'kind': row['kind'], 'name': row['filename'], 'data': base64.b64encode(row['data']).decode()} for row in rows]
