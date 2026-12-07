"""Integration seam only; not registered in the production MCP server.

Construct context ONLY from server-verified OAuth/owner policy, never from tool
arguments or QQ message text. This preview intentionally supports ONE owner.
"""
from __future__ import annotations
from dataclasses import dataclass
from .file_protocol import FileGrant
from .common import Fault, ID, digest, fields, identifier

TOOL_SCOPES = {
    'connect_list_nodes': 'connect.nodes.read',
    'connect_request_snapshot': 'connect.snapshot.request',
    'connect_get_job': 'connect.jobs.read',
}

TOOLS = [
    {'name': name, 'description': description,
     'inputSchema': {'type': 'object', 'properties': {
         key: {'type': 'string', 'pattern': ID.pattern} for key in required},
         'required': required, 'additionalProperties': False},
     'annotations': {'readOnlyHint': name != 'connect_request_snapshot',
                     'destructiveHint': False, 'openWorldHint': False,
                     'idempotentHint': True}}
    for name, required, description in [
        ('connect_list_nodes', [], 'List authorized devices with actual last_seen and online state.'),
        ('connect_request_snapshot', ['node_id', 'request_id'],
         'Create an idempotent read-only snapshot job. Reuse request_id after uncertainty; queued is not completed.'),
        ('connect_get_job', ['job_id'], 'Read an authorized job; collected_at is the sample time, not current live data.'),
    ]
]


@dataclass(frozen=True)
class TrustedContext:
    principal_id: str
    scopes: frozenset[str]
    allowed_nodes: frozenset[str]
    file_grants: tuple[FileGrant, ...] = ()


class Gateway:
    def __init__(self, client, owner_principal_id: str, enabled: bool = False):
        self.client, self.owner_principal_id, self.enabled = client, owner_principal_id, enabled

    def _authorize(self, context, scope):
        if not self.enabled:
            raise Fault('connect_disabled', 403)
        if context.principal_id != self.owner_principal_id or scope not in context.scopes:
            raise Fault('connect_scope_denied', 403)

    def call(self, name: str, args: dict, context: TrustedContext):
        if name == 'connect_list_nodes':
            self._authorize(context, 'connect.nodes.read'); fields(args, set())
            nodes=self.client.request('GET','/v1/nodes')['nodes']
            return {'nodes':[n for n in nodes if n['node_id'] in context.allowed_nodes]}
        if name == 'connect_request_snapshot':
            self._authorize(context, 'connect.snapshot.request')
            fields(args, {'node_id','request_id'})
            nid=identifier(args['node_id']);rid=identifier(args['request_id'])
            if nid not in context.allowed_nodes:
                raise Fault('connect_node_denied', 403)
            key='mcp_'+digest({'principal':context.principal_id,'request_id':rid})
            return self.client.request('POST','/v1/jobs',{
                'node_id':nid,'kind':'system.snapshot','idempotency_key':key,'ttl_seconds':300})
        if name == 'connect_get_job':
            self._authorize(context, 'connect.jobs.read'); fields(args, {'job_id'})
            result=self.client.request('GET','/v1/jobs/'+identifier(args['job_id']))
            if result['node_id'] not in context.allowed_nodes:
                raise Fault('connect_node_denied', 403)
            return result
        raise Fault('unknown_connect_tool', 404)
