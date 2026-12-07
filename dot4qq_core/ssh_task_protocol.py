"""Closed SSH task protocol; separate from the system/content identities."""
from __future__ import annotations

import re
from datetime import datetime
from dot4qq_connect.common import Fault, fields
from .computer_work import OPERATIONS as COMPUTER_OPERATIONS, EXTENDED_KINDS, validate_control

READ = 'devices.tasks.read'
RUN = 'devices.tasks.run'
CANCEL = 'devices.tasks.cancel'
OPERATIONS = frozenset({'tasks.workspaces.list', 'tasks.submit', 'tasks.read', 'tasks.cancel'}) | COMPUTER_OPERATIONS | {'tasks.continue', 'tasks.fork', 'projects.submit', 'commands.submit'}
JOB = re.compile(r'sshtask_[a-f0-9]{32}\Z')
TERMINAL = frozenset({'completed', 'failed', 'cancelled', 'timed_out', 'authorization_lost'})
STATES = TERMINAL | {'submitting', 'accepted', 'running', 'cancel_requested', 'needs_review'}
KIND = frozenset({'runtime.check', 'codex.new'}) | EXTENDED_KINDS


def validate_envelope(raw, device, operation, args):
    from dot4qq_connect.common import decode
    data = decode(raw)
    if set(data) == {'error', 'status'}:
        if (isinstance(data['error'], str) and re.fullmatch(r'ssh_task_[a-z_]{1,80}', data['error'])
                and type(data['status']) is int and 400 <= data['status'] <= 599):
            raise Fault(data['error'], data['status'])
        raise Fault('ssh_task_invalid_response', 502)
    try:
        fields(data, {'schema_version', 'operation', 'device_id', 'hostname', 'sampled_at', 'result'})
        if not (type(data['schema_version']) is int and data['schema_version'] == 1): raise ValueError()
        if not (data['operation'] == operation and data['device_id'] == device['id']): raise ValueError()
        if not (data['hostname'].casefold() == device['hostname'].casefold()): raise ValueError()
        if not (datetime.fromisoformat(data['sampled_at']).tzinfo is not None): raise ValueError()
        result = data['result']
        if operation in COMPUTER_OPERATIONS:
            validate_control(operation, result, args)
        elif operation == 'tasks.workspaces.list':
            fields(result, {'workspaces', 'connection_checked', 'arbitrary_commands_supported'})
            if not (result['connection_checked'] is True and result['arbitrary_commands_supported'] is False): raise ValueError()
            if not (isinstance(result['workspaces'], list) and len(result['workspaces']) <= 16): raise ValueError()
            if not ([w['id'] for w in result['workspaces']] == args['workspace_ids']): raise ValueError()
            for workspace in result['workspaces']:
                fields(workspace, {'id', 'display_name', 'kinds', 'sandbox', 'network_access', 'read_access'})
                if not (isinstance(workspace['display_name'], str) and len(workspace['display_name']) <= 80): raise ValueError()
                if not (isinstance(workspace['kinds'], list) and workspace['kinds'] and len(workspace['kinds']) == len(set(workspace['kinds']))
                        and set(workspace['kinds']) <= KIND): raise ValueError()
                if not (workspace['sandbox'] == 'workspaceWrite' and workspace['network_access'] is False): raise ValueError()
                if not (workspace['read_access'] == 'current_user_readable_files'): raise ValueError()
        else:
            fields(result, {'job_id', 'workspace_id', 'kind', 'state', 'fingerprint', 'created_at',
                'updated_at', 'deadline', 'lease_until', 'heartbeat_at', 'thread_id', 'native_turn_id',
                'native_turn_stopped', 'process_exited', 'cancel_requested', 'result_text', 'events',
                'error_code', 'content_is_untrusted', 'observation', 'replayed'}, {'parent_job_id', 'workspace_mode', 'directory_id'})
            if not (result['job_id'] == args['job_id'] and JOB.fullmatch(result['job_id'])): raise ValueError()
            if not (result['state'] in STATES and result['kind'] in KIND): raise ValueError()
            if not (isinstance(result['workspace_id'], str) and len(result['workspace_id']) <= 64): raise ValueError()
            if not (re.fullmatch('[a-f0-9]{64}', result['fingerprint'])): raise ValueError()
            if not (all(type(result[k]) in (int, float) for k in ('created_at','updated_at','deadline','lease_until'))): raise ValueError()
            if not (result['heartbeat_at'] is None or type(result['heartbeat_at']) in (int, float)): raise ValueError()
            if not (all(type(result[k]) is bool for k in ('native_turn_stopped','process_exited','cancel_requested','replayed'))): raise ValueError()
            if not (isinstance(result['result_text'], str) and len(result['result_text']) <= 8000): raise ValueError()
            if not (result['content_is_untrusted'] is True): raise ValueError()
            if not (result['observation'] in ('recorded', 'stale_heartbeat')): raise ValueError()
            if not (result['error_code'] is None or re.fullmatch('ssh_task_[a-z_]{1,80}', result['error_code'])): raise ValueError()
            for key in ('thread_id','native_turn_id'):
                if not (result[key] is None or isinstance(result[key], str) and 1 <= len(result[key]) <= 128): raise ValueError()
            optional={'parent_job_id','workspace_mode','directory_id'}
            if optional & result.keys():
                if not optional <= result.keys():raise ValueError()
                if result['parent_job_id'] is not None and (not isinstance(result['parent_job_id'],str) or not JOB.fullmatch(result['parent_job_id'])):raise ValueError()
                if result['workspace_mode'] not in ('project','new_task') or not isinstance(result['directory_id'],str) or not JOB.fullmatch(result['directory_id']):raise ValueError()
                if operation=='tasks.submit' and args.get('work_context'):
                    context=args['work_context']
                    if result['parent_job_id']!=context['parent_job_id'] or result['workspace_mode']!=context['workspace_mode']:raise ValueError()
            if not (isinstance(result['events'], list) and len(result['events']) <= 24): raise ValueError()
            for event in result['events']:
                fields(event, {'kind', 'at'})
                if not (isinstance(event['kind'], str) and re.fullmatch('[a-zA-Z0-9_./-]{1,100}', event['kind'])): raise ValueError()
                if not (type(event['at']) in (int,float)): raise ValueError()
            if operation == 'tasks.submit':
                if not (result['fingerprint'] == args['fingerprint']): raise ValueError()
                if not (result['workspace_id'] == args['workspace_id'] and result['kind'] == args['kind']): raise ValueError()
                if not (result['deadline'] <= args['deadline'] and result['lease_until'] <= args['lease_until']): raise ValueError()
        return data
    except (AssertionError, KeyError, TypeError, AttributeError, ValueError, Fault) as exc:
        raise Fault('ssh_task_invalid_response', 502) from exc
