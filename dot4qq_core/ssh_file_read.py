"""Bounded text reads rooted at operator-selected directories, on the device."""
from __future__ import annotations

import hashlib
import os
import re
import stat
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from dot4qq_connect.common import Fault, canonical

MAX_FILE = 256 * 1024
MAX_CHARS = 8000
SUFFIXES = {'.txt', '.md', '.json', '.csv', '.py', '.js', '.ts', '.ps1', '.yaml', '.yml', '.toml'}
SECRET_NAMES = {'auth.json', 'credentials.json', 'authorized_keys', 'known_hosts', 'id_rsa', 'id_ed25519'}
RESERVED = re.compile(r'^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)', re.I)


def relative_path(value, *, directory=False):
    if directory and value == '':
        return []
    if (not isinstance(value, str) or not 1 <= len(value) <= 512 or value.startswith('/')
            or any(not c.isprintable() for c in value) or any(c in value for c in '\\:*?"<>|')):
        raise Fault('ssh_file_path_denied', 403)
    parts = value.split('/')
    if len(parts) > 16 or any(not p or p.startswith('.') or p.endswith((' ', '.')) or len(p) > 128
                             or RESERVED.match(p) or p.casefold() in SECRET_NAMES for p in parts):
        raise Fault('ssh_file_path_denied', 403)
    return parts


def _reparse(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, 'st_file_attributes', 0) & 0x400)


def _windows_open(path):
    import ctypes
    import msvcrt
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    create.restype = wintypes.HANDLE
    handle = create(str(path), 0x80000000, 7, None, 3, 0x02200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_last_error(), 'open_failed')
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(wintypes.HANDLE(handle))
        raise


def _windows_final(fd):
    import ctypes
    import msvcrt
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    final = kernel.GetFinalPathNameByHandleW
    final.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    final.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = final(msvcrt.get_osfhandle(fd), buffer, len(buffer), 0)
    if not 0 < length < len(buffer):
        raise OSError('final_path_failed')
    value = buffer.value
    if value.startswith('\\\\?\\UNC\\'):
        value = '\\\\' + value[8:]
    elif value.startswith('\\\\?\\'):
        value = value[4:]
    return Path(value)


@contextmanager
def safe_open(root, relative, *, directory=False):
    parts = relative_path(relative, directory=directory)
    root = Path(root)
    descriptors = []
    try:
        if _reparse(root.lstat()) or not root.is_dir():
            raise Fault('ssh_file_root_unavailable', 403)
        if os.name == 'nt':
            root_fd = _windows_open(root); descriptors.append(root_fd)
            canonical_root = _windows_final(root_fd)
            fd = _windows_open(root.joinpath(*parts)) if parts else os.dup(root_fd)
            descriptors.append(fd)
            info, actual = os.fstat(fd), _windows_final(fd)
            if _reparse(info) or not actual.is_relative_to(canonical_root):
                raise Fault('ssh_file_link_denied', 403)
            # Reject a parent junction even when it points back inside the root.
            current = root
            for part in parts:
                current = current / part
                if _reparse(current.lstat()):
                    raise Fault('ssh_file_link_denied', 403)
            identity = (info.st_dev, info.st_ino)
            yield fd, actual
            if _windows_final(root_fd) != canonical_root or _windows_final(fd) != actual:
                raise Fault('ssh_file_changed', 409)
            # Scandir takes a path on Windows. Confirm it still names the same
            # directory/file handle before releasing any collected information.
            check = _windows_open(root.joinpath(*parts)); descriptors.append(check)
            final_info = os.fstat(check)
            if (final_info.st_dev, final_info.st_ino) != identity:
                raise Fault('ssh_file_changed', 409)
        else:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            fd = os.open(root, flags | os.O_DIRECTORY); descriptors.append(fd)
            for index, part in enumerate(parts):
                extra = os.O_DIRECTORY if index < len(parts) - 1 or directory else 0
                fd = os.open(part, flags | extra, dir_fd=fd); descriptors.append(fd)
            yield fd, None
    except Fault:
        raise
    except (OSError, ValueError) as exc:
        raise Fault('ssh_file_unavailable', 403) from exc
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def bounded_integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise Fault('ssh_file_invalid_pagination')
    return value


def directory_page(root, args):
    path = args.get('path', '')
    offset = bounded_integer(args.get('offset', 0), 0, 2000)
    limit = bounded_integer(args.get('limit', 30), 1, 50)
    entries = []
    with safe_open(root, path, directory=True) as (fd, actual):
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise Fault('ssh_not_a_directory')
        with os.scandir(actual if os.name == 'nt' else fd) as iterator:
            for index, entry in enumerate(iterator):
                if index >= 2000:
                    raise Fault('ssh_directory_too_large', 413)
                try:
                    relative_path(entry.name)
                    # Windows DirEntry caches find-data with st_nlink=0;
                    # ask stat explicitly before applying the hardlink rule.
                    info = os.stat(entry.path, follow_symlinks=False) if os.name == 'nt' else entry.stat(follow_symlinks=False)
                    if _reparse(info):
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        kind = 'directory'
                    elif (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                          and Path(entry.name).suffix.casefold() in SUFFIXES):
                        kind = 'text_file'
                    else:
                        continue
                    entries.append({'name': entry.name, 'kind': kind,
                                    'bytes': info.st_size if kind == 'text_file' else None,
                                    'modified_at': datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat()})
                except (Fault, OSError, ValueError):
                    continue
        entries.sort(key=lambda item: (item['name'].casefold(), item['name']))
    revision = hashlib.sha256(canonical(entries).encode()).hexdigest()
    if offset and args.get('expected_revision') != revision:
        raise Fault('ssh_directory_changed', 409)
    return {'path': path, 'entries': entries[offset:offset + limit], 'revision': revision,
            'next_offset': offset + limit if offset + limit < len(entries) else None,
            'content_is_untrusted': True}


def text_page(root, args):
    path = args['path']
    if Path(path).suffix.casefold() not in SUFFIXES:
        raise Fault('ssh_file_type_denied', 403)
    offset = bounded_integer(args.get('offset', 0), 0, MAX_FILE)
    length = bounded_integer(args.get('max_chars', 4000), 1, MAX_CHARS)
    with safe_open(root, path) as (fd, _):
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise Fault('ssh_file_link_denied', 403)
        if before.st_size > MAX_FILE:
            raise Fault('ssh_file_too_large', 413)
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, min(16384, MAX_FILE + 1 - size))
            if not chunk:
                break
            chunks.append(chunk); size += len(chunk)
            if size > MAX_FILE:
                raise Fault('ssh_file_too_large', 413)
        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_nlink) != (after.st_size, after.st_mtime_ns, after.st_nlink):
            raise Fault('ssh_file_changed', 409)
        raw = b''.join(chunks)
    revision = hashlib.sha256(raw).hexdigest()
    expected = args.get('expected_sha256')
    if expected is not None and expected != revision:
        raise Fault('ssh_file_changed', 409)
    if offset and expected is None:
        raise Fault('ssh_file_revision_required', 409)
    try:
        content = raw.decode('utf-8-sig')
        if '\x00' in content:
            raise ValueError()
    except (ValueError, UnicodeError) as exc:
        raise Fault('ssh_file_not_utf8_text', 415) from exc
    if offset > len(content):
        raise Fault('ssh_file_invalid_pagination')
    return {'path': path, 'text': content[offset:offset + length], 'offset': offset,
            'next_offset': offset + length if offset + length < len(content) else None,
            'sha256': revision, 'bytes': len(raw), 'encoding': 'utf-8', 'content_is_untrusted': True}
