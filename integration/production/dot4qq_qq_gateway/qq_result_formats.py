"""Bounded result formats; also distributed verbatim with the QQ adapter."""
from __future__ import annotations

import io
import stat
import warnings
import zipfile
from pathlib import PurePosixPath
from xml.etree import ElementTree as ET

MAX_RESULT_BYTES = 4 * 1024 * 1024
MIMES = {'.txt': 'text/plain', '.md': 'text/markdown', '.png': 'image/png',
    '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation'}


def result_filename(value):
    if (not isinstance(value,str) or not 1 <= len(value) <= 120 or value.startswith('.')
            or any(c in '/\\:' or ord(c)<32 or ord(c)==127 for c in value)
            or value.endswith((' ','.')) or PurePosixPath(value.lower()).suffix not in MIMES):
        raise ValueError('unsupported_result_filename')
    return value


def result_mime(filename):
    return MIMES[PurePosixPath(result_filename(filename).lower()).suffix]


def _xml(raw):
    if len(raw)>2*1024*1024 or b'\x00' in raw or b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
        raise ValueError('unsafe_result_xml')
    try:return ET.fromstring(raw)
    except ET.ParseError:raise ValueError('invalid_result_xml') from None


def _office(raw, extension):
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries=archive.infolist();names=[entry.filename for entry in entries]
            if not 1 <= len(entries) <= 512 or len(set(names))!=len(names):
                raise ValueError('invalid_office_entries')
            total=0
            for entry in entries:
                path=PurePosixPath(entry.filename)
                if (not entry.filename or '\\' in entry.filename or path.is_absolute()
                        or any(part in ('..','.') for part in entry.filename.split('/') if part)
                        or ':' in entry.filename or '\x00' in entry.filename
                        or stat.S_ISLNK(entry.external_attr>>16) or entry.flag_bits&1
                        or entry.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)):
                    raise ValueError('unsafe_office_entry')
                total+=entry.file_size
                if total>32*1024*1024 or entry.file_size>max(2*1024*1024,entry.compress_size*200):
                    raise ValueError('office_expansion_limit')
                lowered=entry.filename.lower()
                if any(part in lowered for part in ('vbaproject','/embeddings/','activex/')):
                    raise ValueError('active_office_content_denied')
                if lowered.endswith(('.xml','.rels')):
                    root=_xml(archive.read(entry))
                    if lowered.endswith('.rels') and any(
                            element.attrib.get('TargetMode','').lower()=='external' for element in root.iter()):
                        raise ValueError('external_office_relationship_denied')
            main='word/document.xml' if extension=='.docx' else 'ppt/presentation.xml'
            expected=('application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'
                if extension=='.docx' else 'application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml')
            if main not in names or '[Content_Types].xml' not in names or '_rels/.rels' not in names:
                raise ValueError('invalid_office_package')
            content_types=_xml(archive.read('[Content_Types].xml'))
            if not any(item.attrib.get('PartName')=='/'+main and item.attrib.get('ContentType')==expected
                    for item in content_types):raise ValueError('office_format_mismatch')
            if any(any(marker in item.attrib.get('ContentType','').lower() for marker in ('macroenabled','vba','oleobject'))
                    for item in content_types):raise ValueError('active_office_content_denied')
            # Read all members, verifying sizes/CRC without extracting paths.
            for entry in entries:
                if not entry.is_dir() and len(archive.read(entry))!=entry.file_size:
                    raise ValueError('invalid_office_entry')
    except (zipfile.BadZipFile,RuntimeError,NotImplementedError,EOFError,OverflowError):
        raise ValueError('invalid_office_package') from None


def validate_result(filename,raw,mime_type=None):
    filename=result_filename(filename);mime=result_mime(filename)
    if not isinstance(raw,bytes) or not 1<=len(raw)<=MAX_RESULT_BYTES:raise ValueError('result_size_exceeded')
    extension=PurePosixPath(filename.lower()).suffix
    allowed={mime,'application/octet-stream'}
    if extension in ('.txt','.md'):allowed.update({'text/plain','text/markdown'})
    if extension in ('.docx','.pptx'):allowed.add('application/zip')
    if mime_type is not None and (not isinstance(mime_type,str) or mime_type.split(';',1)[0].strip().lower() not in allowed):
        raise ValueError('result_mime_mismatch')
    if extension in ('.txt','.md'):
        if raw.startswith((b'MZ',b'\x7fELF',b'PK\x03\x04',b'%PDF-',b'\x89PNG',b'GIF8',b'\xff\xd8')):
            raise ValueError('result_format_mismatch')
        try:text=raw.decode('utf-8-sig')
        except UnicodeError:raise ValueError('utf8_result_required') from None
        if any((ord(c)<32 and c not in '\r\n\t') or ord(c)==127 for c in text):
            raise ValueError('invalid_result_text')
    elif extension=='.png':
        from PIL import Image,UnidentifiedImageError
        try:
            if not raw.startswith(b'\x89PNG\r\n\x1a\n'):raise ValueError('invalid_result_png')
            offset=8
            while offset<len(raw):
                if len(raw)-offset<12:raise ValueError('invalid_result_png')
                length=int.from_bytes(raw[offset:offset+4],'big');kind=raw[offset+4:offset+8]
                offset+=12+length
                if offset>len(raw):raise ValueError('invalid_result_png')
                if kind==b'IEND':
                    if length!=0 or offset!=len(raw):raise ValueError('invalid_result_png')
                    break
            else:raise ValueError('invalid_result_png')
            with warnings.catch_warnings():
                warnings.simplefilter('error',Image.DecompressionBombWarning)
                with Image.open(io.BytesIO(raw)) as image:
                    if image.format!='PNG' or image.width*image.height>12_000_000 or getattr(image,'n_frames',1)!=1:
                        raise ValueError('invalid_result_png')
                    image.verify()
                with Image.open(io.BytesIO(raw)) as image:image.load()
            if not raw.endswith(b'\x00\x00\x00\x00IEND\xaeB`\x82'):raise ValueError('invalid_result_png')
        except (OSError,UnidentifiedImageError,Image.DecompressionBombError,Image.DecompressionBombWarning,SyntaxError):
            raise ValueError('invalid_result_png') from None
    else:_office(raw,extension)
    return mime


def inferred_filename(raw,mime_type=None):
    known=(mime_type or '').split(';',1)[0].strip().lower()
    for extension,mime in MIMES.items():
        if mime==known:return 'result'+extension
    if raw.startswith(b'\x89PNG\r\n\x1a\n'):return 'result.png'
    if raw.startswith(b'PK\x03\x04'):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                names=archive.namelist()
                if 'word/document.xml' in names:return 'result.docx'
                if 'ppt/presentation.xml' in names:return 'result.pptx'
        except zipfile.BadZipFile:pass
        raise ValueError('unsupported_result_format')
    return 'result.txt'
