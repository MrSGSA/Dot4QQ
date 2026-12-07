from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import logging
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .common import Fault, MAX_BODY, canonical, decode, fields, identifier
from .store import Store

log = logging.getLogger('dot4qq_connect')


class Trust:
    """Explicit certificate fingerprints; a valid CA signature alone is insufficient."""
    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.refresh()

    def refresh(self):
        data = decode(self.path.read_bytes())
        fields(data, {'principals'})
        if not isinstance(data['principals'], list) or not 1 <= len(data['principals']) <= 100:
            raise Fault('invalid_trust_inventory')
        lookup, node_ids, ids = {}, set(), set()
        for p in data['principals']:
            fields(p, {'id', 'role', 'cert_sha256', 'enabled'})
            identifier(p['id'])
            if p['role'] not in ('admin', 'node') or type(p['enabled']) is not bool:
                raise Fault('invalid_trust_principal')
            fp = p['cert_sha256']
            if not isinstance(fp, str) or len(fp) != 64 or any(c not in '0123456789abcdef' for c in fp):
                raise Fault('invalid_certificate_fingerprint')
            if fp in lookup or p['id'] in ids:
                raise Fault('duplicate_trust_principal')
            ids.add(p['id']); lookup[fp] = dict(p)
            if p['role'] == 'node' and p['enabled']:
                node_ids.add(p['id'])
        with self._lock:
            self.lookup, self.node_ids = lookup, node_ids

    def authenticate(self, der: bytes | None):
        # Reload on every request. Small inventory; revocations take effect immediately.
        self.refresh()
        fp = hashlib.sha256(der or b'').hexdigest()
        with self._lock:
            p = self.lookup.get(fp)
            if not p or not p['enabled']:
                raise Fault('certificate_not_enrolled', 403)
            return dict(p)

    def nodes(self):
        with self._lock:
            return set(self.node_ids)


def validate_bind(host: str, allow_private: bool):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise Fault('bind_requires_numeric_ip') from exc
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise Fault('unsafe_bind_address')
    if not ip.is_loopback and not (allow_private and ip.is_private):
        raise Fault('non_loopback_requires_private_bind_opt_in')


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(self, address, store, trust, tls, allowed_peers=None, file_store=None):
        self.store, self.trust, self.tls = store, trust, tls
        self.file_store = file_store
        self.file_purge_at = 0
        self.allowed_peers = allowed_peers
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)

    def get_request(self):
        sock, addr = self.socket.accept()
        if self.allowed_peers is not None and addr[0] not in self.allowed_peers:
            sock.close()
            raise ConnectionAbortedError('peer_not_allowed')
        sock.settimeout(8)
        try:
            # Handshake in worker, not in the accept loop.
            conn = self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
            return conn, addr
        except BaseException:
            sock.close()
            raise

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Never log raw request bodies, credentials, or certificate details.
        log.warning('connection_handler_failed')

    def service_actions(self):
        if self.file_store is not None and time.monotonic() >= self.file_purge_at:
            self.file_purge_at = time.monotonic()+30
            try: self.file_store.purge()
            except Exception as exc: log.warning('file_cache_cleanup_failed type=%s',type(exc).__name__)


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'Dot4QQConnectDev'
    sys_version = ''

    def log_message(self, fmt, *args):
        pass

    def setup(self):
        self.request.do_handshake()
        super().setup()

    def _reply(self, status, data):
        body = canonical(data).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _body(self):
        if self.headers.get('Transfer-Encoding'):
            raise Fault('transfer_encoding_not_supported')
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) != 1 or not lengths[0].isdigit():
            raise Fault('content_length_required', 411)
        length = int(lengths[0])
        if not 0 < length <= MAX_BODY:
            raise Fault('body_too_large', 413)
        if self.headers.get_content_type() != 'application/json':
            raise Fault('json_required', 415)
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise Fault('incomplete_body')
        return decode(raw)

    def _dispatch(self, method):
        p = self.server.trust.authenticate(self.connection.getpeercert(binary_form=True))
        path = self.path
        if '?' in path or '#' in path or '%' in path:
            raise Fault('invalid_path')
        body = self._body() if method == 'POST' else None
        if path.startswith('/v1/files/'):
            return self._files(p, method, path, body)
        if method == 'GET' and path == '/v1/health':
            return {'ok': True, 'version': __version__, 'development_only': True}
        if p['role'] == 'node':
            if method == 'POST' and path == '/v1/heartbeat':
                fields(body, {'boot_id', 'agent_version'}, {'paused'})
                return self.server.store.heartbeat(p['id'], body['boot_id'], body['agent_version'], body.get('paused', False))
            if method == 'POST' and path == '/v1/claim':
                fields(body, set())
                return {'job': self.server.store.claim(p['id'])}
            if method == 'POST' and path == '/v1/results':
                fields(body, {'job_id', 'lease_token', 'result'})
                return self.server.store.complete(p['id'], body['job_id'], body['lease_token'], body['result'])
            raise Fault('role_denied', 403)
        if method == 'GET' and path == '/v1/nodes':
            return {'nodes': self.server.store.nodes(self.server.trust.nodes())}
        if method == 'POST' and path == '/v1/jobs':
            fields(body, {'node_id', 'kind', 'idempotency_key'}, {'ttl_seconds'})
            if body['node_id'] not in self.server.trust.nodes():
                raise Fault('node_not_enrolled', 404)
            return self.server.store.create_job(p['id'], body['node_id'], body['idempotency_key'],
                                                body['kind'], body.get('ttl_seconds', 300))
        parts = path.split('/')
        if len(parts) == 4 and parts[1:3] == ['v1', 'jobs'] and method == 'GET':
            return self.server.store.get_job(p['id'], identifier(parts[3]))
        if len(parts) == 5 and parts[1:3] == ['v1', 'jobs'] and parts[4] == 'cancel' and method == 'POST':
            fields(body, set())
            return self.server.store.cancel(p['id'], identifier(parts[3]))
        raise Fault('route_not_found', 404)

    def _files(self, principal, method, path, body):
        store = self.server.file_store
        if store is None: raise Fault('files_disabled',403)
        if principal['role'] == 'node':
            if method == 'POST' and path == '/v1/files/heartbeat':
                fields(body,{'grants','paused'})
                return store.announce(principal['id'],body['grants'],body['paused'])
            if method == 'POST' and path == '/v1/files/claim':
                fields(body,set()); return {'job':store.claim(principal['id'])}
            if method == 'POST' and path == '/v1/files/results':
                fields(body,{'job_id','lease_token','result'})
                return store.complete(principal['id'],body['job_id'],body['lease_token'],body['result'])
            raise Fault('role_denied',403)
        if method == 'POST' and path == '/v1/files/jobs':
            fields(body,{'node_id','kind','idempotency_key','request'})
            if body['node_id'] not in self.server.trust.nodes(): raise Fault('node_not_enrolled',404)
            return store.create_job(principal['id'],body['node_id'],body['idempotency_key'],body['kind'],body['request'])
        parts = path.split('/')
        if len(parts)==5 and parts[1:4]==['v1','files','jobs'] and method=='GET':
            return store.get_job(principal['id'],identifier(parts[4]))
        if len(parts)==6 and parts[1:4]==['v1','files','jobs'] and parts[5]=='cancel' and method=='POST':
            fields(body,set()); return store.cancel(principal['id'],identifier(parts[4]))
        raise Fault('route_not_found',404)

    def _run(self, method):
        try:
            data = self._dispatch(method)
            self._reply(200, data)
        except Fault as exc:
            self._reply(exc.status, {'error': exc.code})
        except (TimeoutError, ConnectionError, ssl.SSLError):
            self.close_connection = True
        except Exception as exc:
            log.error('request_failed type=%s', type(exc).__name__)
            self._reply(500, {'error': 'internal_error'})

    def do_GET(self):
        self._run('GET')

    def do_POST(self):
        self._run('POST')


def make_server(host, port, db, ca, cert, key, trust, allow_private=False, allowed_peers=None, *, files_db=None):
    validate_bind(host, allow_private)
    if not ipaddress.ip_address(host).is_loopback and not allowed_peers:
        raise Fault('private_bind_requires_peer_allowlist')
    if allowed_peers is not None:
        if not isinstance(allowed_peers, (list, tuple, set)) or not 1 <= len(allowed_peers) <= 32:
            raise Fault('invalid_peer_allowlist')
        peers = set()
        for value in allowed_peers:
            try: peer = ipaddress.ip_address(value)
            except ValueError as exc: raise Fault('invalid_peer_allowlist') from exc
            if peer.version != 4 or not peer.is_private or peer.is_unspecified or peer.is_multicast or peer.is_link_local:
                raise Fault('invalid_peer_allowlist')
            peers.add(str(peer))
        allowed_peers = peers
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_verify_locations(cafile=str(ca))
    tls.load_cert_chain(str(cert), str(key))
    file_store = None
    if files_db is not None:
        if Path(files_db).resolve() == Path(db).resolve() or Path(files_db).is_symlink(): raise Fault('separate_files_database_required')
        from .file_store import FileStore
        file_store = FileStore(files_db)
    return Server((host, port), Store(db), Trust(trust), tls, allowed_peers, file_store)


class Client:
    """Direct HTTPS only. Does not inherit HTTP_PROXY / HTTPS_PROXY or follow redirects."""
    def __init__(self, url, ca, cert, key, timeout=10):
        u = urlsplit(url)
        if u.scheme != 'https' or not u.hostname or u.username or u.password or u.path not in ('', '/') or u.query or u.fragment:
            raise Fault('invalid_hub_url')
        self.host, self.port, self.timeout = u.hostname, u.port or 443, timeout
        self.tls = ssl.create_default_context(cafile=str(ca))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(str(cert), str(key))

    def request(self, method, path, payload=None):
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.tls, timeout=self.timeout)
        try:
            raw = canonical(payload).encode() if payload is not None else None
            if raw is not None and len(raw) > MAX_BODY:
                raise Fault('body_too_large', 413)
            headers = {'Content-Type': 'application/json'} if raw is not None else {}
            conn.request(method, path, raw, headers)
            r = conn.getresponse()
            b = r.read(MAX_BODY+1)
            value = decode(b)
            if r.status != 200:
                # Only our fixed machine error codes leave the remote response.
                code = value.get('error', 'http_error')
                if not isinstance(code, str) or not code.replace('_','').isalnum() or len(code)>80:
                    code = 'http_error'
                raise Fault(code, r.status)
            return value
        finally:
            conn.close()


def main():
    p = argparse.ArgumentParser(description='Development-only mTLS read-only hub; no QQ connection.')
    p.add_argument('--bind', default='127.0.0.1')
    p.add_argument('--port', type=int, default=18443)
    p.add_argument('--db', required=True)
    p.add_argument('--ca', required=True); p.add_argument('--cert', required=True); p.add_argument('--key', required=True)
    p.add_argument('--trust', required=True)
    p.add_argument('--files-db', help='Opt in to file capabilities using a separate file-results database')
    p.add_argument('--allow-private-bind', action='store_true')
    p.add_argument('--allow-peer', action='append', help='Exact private IPv4 peer; required for a private bind')
    a = p.parse_args()
    logging.basicConfig(level=logging.INFO)
    server = make_server(a.bind, a.port, a.db, a.ca, a.cert, a.key, a.trust, a.allow_private_bind, a.allow_peer, files_db=a.files_db)
    print(f'Development hub listening on {a.bind}:{server.server_port}; QQ integration OFF', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == '__main__':
    main()
