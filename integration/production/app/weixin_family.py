"""Use one family OAuth connection with a proof for each verified Weixin event."""
from __future__ import annotations

import hmac

from dot4qq_connect.common import Fault
from dot4qq_core.weixin_binding import FAMILY_ADAPTER_PREFIX, identifier
from dot4qq_core.weixin_permissions import DOCUMENT_SCOPES

from .weixin import (DOCUMENT_TOOLS, FAMILY_DOCUMENT_INSTRUCTIONS, FAMILY_EVENT_DEF, FAMILY_INSTRUCTIONS,
                     FAMILY_MEDIA_INSTRUCTIONS, FAMILY_REPLY_RULES, MEDIA_READ, MEDIA_REPLY,
                     SCOPES, Weixin, js)


FAMILY_PRINCIPAL = 'oauth:weixin-family'
EVENT_TOKEN = {'type': 'string', 'pattern': '^[0-9a-f]{64}$',
               'description': 'Copy this value from the current verified Weixin event. Keep it out of the reply.'}
FAMILY_EVENT = FAMILY_EVENT_DEF | {
    'description': 'A message from an approved family Weixin private chat. Use its own event_token for the turn.',
    'payloadSchema': FAMILY_EVENT_DEF['payloadSchema'] | {
        'properties': FAMILY_EVENT_DEF['payloadSchema']['properties'] | {'event_token': EVENT_TOKEN},
        'required': [*FAMILY_EVENT_DEF['payloadSchema']['required'], 'event_token'],
    },
}
FAMILY_PUBLIC_TOOLS = {
    'prepare_weixin_turn': 'prepare_family_weixin_turn',
    'commit_weixin_turn': 'commit_family_weixin_turn',
    'get_weixin_turn_status': 'get_family_weixin_turn_status',
    'read_weixin_attachment': 'read_family_weixin_attachment',
    'import_weixin_reply_file': 'import_family_weixin_reply_file',
}
TURN_TOOLS = FAMILY_PUBLIC_TOOLS.keys() | DOCUMENT_TOOLS.keys()


class FamilyMember(Weixin):
    def event_token(self, binding, message_id):
        message = js(['weixin-family-event', binding.chat_id, binding.generation, message_id])
        return hmac.digest(self.token.encode(), message.encode(), 'sha256').hex()

    def message_event(self, binding, message_id, event_id, timestamp):
        event = super().message_event(binding, message_id, event_id, timestamp)
        event['data']['event_token'] = self.event_token(binding, message_id)
        return event

    def check_event_token(self, binding, args, token):
        if not isinstance(token, str) or len(token) != 64 or not token.isascii():
            raise ValueError('weixin_family_event_token_required')
        if 'turn_id' in args:
            with self.db.connect() as c:
                turn = self.turn_for_call(c, args, binding.principal)
                if turn['generation'] != binding.generation:
                    raise ValueError('weixin_turn_not_found')
                message_id = turn['message_id']
        else:
            message_id = identifier(args.get('message_id'))
        if not hmac.compare_digest(token, self.event_token(binding, message_id)):
            raise ValueError('weixin_family_event_token_denied')


class WeixinFamily:
    only = True
    enabled = True
    role = 'family'
    devices = None
    principal = FAMILY_PRINCIPAL
    event_definition = FAMILY_EVENT
    tool_aliases = {public: original for original, public in FAMILY_PUBLIC_TOOLS.items()}
    catalogue_names = frozenset(tool_aliases.keys() | DOCUMENT_TOOLS.keys())

    def __init__(self, members, *, legacy_slot):
        self.members = members
        self.legacy_slot = legacy_slot
        if (legacy_slot not in members or len({member.db.path for member in members.values()}) != len(members)
                or len({member.principal for member in members.values()}) != len(members)):
            raise ValueError('weixin_family_requires_distinct_member_ledgers')
        for slot, member in members.items():
            binding = member.binding()
            if binding.role != 'family' or binding.adapter_id != FAMILY_ADAPTER_PREFIX + slot:
                raise ValueError('weixin_family_slot_binding_mismatch')
        self.delivery_dbs = tuple(member.db for member in members.values())
        self.scopes = frozenset().union(*(member.scopes for member in members.values()))

    @property
    def instructions(self):
        media = FAMILY_MEDIA_INSTRUCTIONS if {MEDIA_READ, MEDIA_REPLY} & self.scopes else ''
        documents = FAMILY_DOCUMENT_INSTRUCTIONS if DOCUMENT_SCOPES & self.scopes else ''
        workflow = FAMILY_INSTRUCTIONS.strip() + media + documents
        for original, public in FAMILY_PUBLIC_TOOLS.items():
            workflow = workflow.replace(original, public)
        return (
            FAMILY_REPLY_RULES + '\n\n'
            'Use prepare_family_weixin_turn to open the verified event, commit_family_weixin_turn to reply, '
            'and get_family_weixin_turn_status to check delivery. Use only the private chat verified by the event. '
            'Copy event_token from the same delivered event into all turn tool arguments. '
            'Keep it out of visible content. ' + workflow
        )

    def subscription_target(self, principal, scopes, chat_id):
        if principal == self.principal and SCOPES <= scopes:
            for member in self.members.values():
                try:
                    binding = member.binding()
                except (ValueError, OSError):
                    continue
                if binding.chat_id == chat_id:
                    return member
        raise ValueError('weixin_family_chat_not_authorized')

    def tools(self, principal, scopes):
        if principal != self.principal or not SCOPES <= scopes:
            return []
        tools = {}
        for member in self.members.values():
            for tool in member.tools(member.principal, scopes):
                name = FAMILY_PUBLIC_TOOLS.get(tool['name'], tool['name'])
                schema = tool['inputSchema']
                existing = tools.get(name)
                if existing and 'attachment_ids' in existing['inputSchema']['properties'] and 'attachment_ids' not in schema['properties']:
                    continue
                tools[name] = tool | {
                    'name': name,
                    'description': 'Select the Dot4QQ 家人 connection. This tool requires its verified event_token. '
                                   + tool['description'],
                    'inputSchema': schema | {
                        'properties': schema['properties'] | {'event_token': EVENT_TOKEN},
                        'required': [*schema['required'], 'event_token'],
                    },
                }
        return list(tools.values())

    def call(self, name, args, principal, scopes, bearer=None):
        if name not in TURN_TOOLS:
            raise Fault('weixin_family_tool_denied', 403)
        member = self.subscription_target(principal, scopes, args.get('chat_id'))
        binding = member.binding()
        data = dict(args)
        event_token = data.pop('event_token', None)
        member.check_event_token(binding, data, event_token)
        return member.call(name, data, binding.principal, scopes, bearer)

    def can_deliver(self, job):
        return any(job['principal'] == member.principal and member.can_deliver(job)
                   for member in self.members.values())

    def attach(self, app, wake):
        self.members[self.legacy_slot].attach(app, wake)
        for slot, member in self.members.items():
            member.attach(app, wake, prefix='/members/' + slot)
