"""Bounded JSONL client for the installed Codex app-server protocol.

No shell interpolation, model calls, credential export or approval grants.
The caller chooses an operator-owned argv; remote/user text never becomes argv.
"""
from __future__ import annotations

import json
import queue
import re
import subprocess
import threading

from dot4qq_connect.common import Fault

MAX_FRAME = 8 * 1024 * 1024


class CodexRPC:
    def __init__(self, argv, *, env=None, cwd=None, timeout=20, initialize=True,
                 collect_notifications=True, process_factory=subprocess.Popen):
        self.timeout = timeout
        self._pending = {}
        self._lock = threading.RLock()
        self._seq = 0
        self._closed = False
        self.collect_notifications = collect_notifications
        self.notifications = queue.Queue(maxsize=512)
        self.process = process_factory(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=env, cwd=cwd, bufsize=0,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self._reader = threading.Thread(target=self._read, daemon=True, name='codex-rpc-reader')
        self._reader.start()
        try:
            if initialize:
                self.call('initialize', {'clientInfo': {'name': 'dot4qq_cli', 'title': 'Dot4QQ CLI', 'version': '0.1.0'}})
                self._write({'method': 'initialized', 'params': {}})
        except BaseException:
            self.close()
            raise

    def _write(self, obj):
        raw = json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8') + b'\n'
        if len(raw) > MAX_FRAME:
            raise Fault('codex_frame_too_large', 413)
        with self._lock:
            if self._closed:
                raise Fault('codex_connection_closed', 503)
            try:
                remaining = memoryview(raw)
                while remaining:
                    written = self.process.stdin.write(remaining)
                    if not written:
                        raise OSError('Closed Codex stdin')
                    remaining = remaining[written:]
                self.process.stdin.flush()
            except (OSError, ValueError) as exc:
                raise Fault('codex_connection_closed', 503) from exc

    def _read(self):
        try:
            while True:
                line = self.process.stdout.readline(MAX_FRAME + 1)
                if not line:
                    break
                if len(line) > MAX_FRAME or not line.endswith(b'\n'):
                    break
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    break
                if 'method' in obj:
                    if 'id' in obj:
                        # Never approve an unattended shell/file/permission request.
                        self._write({'id': obj['id'], 'error': {'code': -32601,
                            'message': 'Interactive approval requires the local Codex client'}})
                    elif self.collect_notifications:
                        try:
                            self.notifications.put_nowait(obj)
                        except queue.Full:
                            # Loss of a native event must be visible to the supervisor.
                            break
                else:
                    with self._lock:
                        target = self._pending.get(obj.get('id'))
                    if target is not None:
                        target.put_nowait(obj)
        except (OSError, ValueError, TypeError, Fault, queue.Full):
            pass
        finally:
            with self._lock:
                self._closed = True
                for target in self._pending.values():
                    try:
                        target.put_nowait(None)
                    except queue.Full:
                        pass

    def call(self, method, params, *, timeout=None):
        target = queue.Queue(maxsize=1)
        with self._lock:
            self._seq += 1
            request_id = self._seq
            self._pending[request_id] = target
        try:
            self._write({'id': request_id, 'method': method, 'params': params})
            try:
                reply = target.get(timeout=self.timeout if timeout is None else timeout)
            except queue.Empty as exc:
                raise Fault('codex_response_timeout', 504) from exc
            if reply is None:
                raise Fault('codex_connection_closed', 503)
            if 'error' in reply:
                # Upstream messages can contain host paths, commands or tokens.
                code = reply['error'].get('code') if isinstance(reply['error'], dict) else None
                if not initialize_safe_error(code):
                    raise Fault('codex_rpc_rejected', 502)
                status = reply['error'].get('status', 502)
                if type(status) is not int or not 400 <= status <= 599:
                    status = 502
                raise Fault(code, status)
            result = reply.get('result')
            if not isinstance(result, dict):
                raise Fault('codex_invalid_response', 502)
            return result
        finally:
            with self._lock:
                self._pending.pop(request_id, None)

    def close(self):
        with self._lock:
            self._closed = True
        if self.process.poll() is None:
            try:
                self.process.stdin.close()
                self.process.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                self.process.terminate()
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=3)
        for stream in (self.process.stdout, self.process.stdin):
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def initialize_safe_error(code):
    return isinstance(code, str) and re.fullmatch(r'codex_[a-z_]{1,80}', code) is not None
