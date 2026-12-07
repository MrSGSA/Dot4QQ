"""Local operator policy. Neither tool arguments nor document text supply grants."""
from __future__ import annotations

import time
from pathlib import Path

from dot4qq_connect.common import Fault, decode, fields, identifier
from dot4qq_connect.gateway import TrustedContext
from dot4qq_connect.file_protocol import FILE_SCOPES, FileGrant, operations

CONNECT_SCOPES = frozenset({'connect.nodes.read', 'connect.snapshot.request', 'connect.jobs.read'})
ARTIFACT_READ = 'artifacts.text.read'
ARTIFACT_WRITE = 'artifacts.text.write'
ARTIFACT_EXPORT = 'artifacts.text.export'
RESULT_SCOPES = frozenset({'artifacts.results.import', 'artifacts.results.export'})
FEATURE_SCOPES = CONNECT_SCOPES | FILE_SCOPES | RESULT_SCOPES | {ARTIFACT_READ, ARTIFACT_WRITE, ARTIFACT_EXPORT}


def bounded_names(values, validator=identifier):
    if not isinstance(values, list) or len(values) > 100:
        raise Fault('invalid_feature_policy')
    result = frozenset(validator(value) for value in values)
    if len(result) != len(values):
        raise Fault('invalid_feature_policy')
    return result


def principal_name(value):
    if not isinstance(value, str) or not value or len(value) > 128 or any(ord(c) < 33 for c in value):
        raise Fault('invalid_policy_principal')
    return value


class Policy:
    """Reload every operation, so revoking an existing local grant takes effect."""

    def __init__(self, path, clock=time.time):
        self.path, self.clock = Path(path), clock
        self.load()

    def load(self):
        try:
            if self.path.is_symlink() or self.path.stat().st_size > 64 * 1024:
                raise Fault('invalid_feature_policy')
            data = decode(self.path.read_bytes())
            fields(data, {'principal_id', 'scopes', 'allowed_nodes', 'allowed_chats', 'expires_at'}, {'file_roots'})
            principal_name(data['principal_id'])
            data['scopes'] = bounded_names(data['scopes'])
            data['allowed_nodes'] = bounded_names(data['allowed_nodes'])
            data['allowed_chats'] = bounded_names(data['allowed_chats'])
            if not data['scopes'].issubset(FEATURE_SCOPES):
                raise Fault('invalid_feature_policy')
            expiry = data['expires_at']
            if expiry is not None and (type(expiry) is not int or expiry < 1):
                raise Fault('invalid_feature_policy')
            if expiry is not None and expiry <= self.clock():
                raise Fault('feature_policy_expired', 403)
            roots = data.get('file_roots', [])
            if not isinstance(roots,list) or len(roots)>16: raise Fault('invalid_file_grant')
            seen=set()
            for root in roots:
                fields(root,{'node_id','root_id','grant_id','chat_id','expires_at','operations','share_with_dot'})
                for key in ('node_id','root_id','grant_id','chat_id'): identifier(root[key])
                operations(root['operations'])
                if (type(root['share_with_dot']) is not bool or type(root['expires_at']) is not int
                        or root['expires_at'] <= 0
                        or (expiry is not None and root['expires_at'] > expiry)
                        or root['node_id'] not in data['allowed_nodes']
                        or root['chat_id'] not in data['allowed_chats']): raise Fault('invalid_file_grant')
                pair=(root['node_id'],root['root_id'],root['chat_id'])
                if pair in seen: raise Fault('duplicate_file_root')
                seen.add(pair)
            return data
        except OSError as exc:
            raise Fault('feature_policy_unavailable', 403) from exc

    def context(self, principal_id, authenticated_scopes, required_scope):
        data = self.load()
        if principal_id != data['principal_id'] or required_scope not in data['scopes']:
            raise Fault('feature_policy_denied', 403)
        # A legacy static MCP token gets no new scopes. OAuth must grant them.
        scopes = frozenset(authenticated_scopes) & data['scopes']
        if required_scope not in scopes:
            raise Fault('feature_scope_denied', 403)
        grants=tuple(FileGrant(**(root | {'operations':operations(root['operations'])})) for root in data.get('file_roots',[]))
        return TrustedContext(principal_id, scopes, data['allowed_nodes'], grants), data['allowed_chats']
