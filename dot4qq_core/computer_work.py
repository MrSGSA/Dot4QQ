"""Closed computer operations and independent execution grants."""
from dot4qq_connect.common import Fault, fields

COMPUTER_READ = 'devices.computer.read'
CONTINUE = 'devices.tasks.continue'
PROJECT = 'devices.projects.run'
COMMAND = 'devices.commands.run'
OPERATIONS = frozenset({'computer.inspect', 'commands.list'})
QUERIES = frozenset({'processes', 'services', 'network'})
EXTENDED_KINDS = frozenset({'codex.continue', 'codex.fork', 'codex.project', 'command.run'})


def validate_control(operation, value, args):
    if operation == 'commands.list':
        fields(value, {'commands', 'arbitrary_commands_supported'})
        if value['arbitrary_commands_supported'] is not False or not isinstance(value['commands'], list) or len(value['commands']) > 32:
            raise ValueError()
        seen = set()
        for item in value['commands']:
            fields(item, {'id', 'display_name', 'workspace_ids', 'writes_workspace'})
            from .ssh_content import names
            names([item['id']]); names(item['workspace_ids'])
            if item['id'] in seen or type(item['writes_workspace']) is not bool:
                raise ValueError()
            seen.add(item['id'])
            if not isinstance(item['display_name'], str) or not 1 <= len(item['display_name']) <= 80:
                raise ValueError()
    else:
        fields(value, {'query', 'items', 'truncated', 'content_is_untrusted'})
        if value['query'] != args['query'] or value['query'] not in QUERIES or type(value['truncated']) is not bool or value['content_is_untrusted'] is not True:
            raise ValueError()
        if not isinstance(value['items'], list) or len(value['items']) > 100:
            raise ValueError()
        columns = {'processes': {'pid', 'name', 'working_set_bytes'},
                   'services': {'name', 'display_name', 'status'},
                   'network': {'name', 'family', 'address', 'internal'}}[value['query']]
        for item in value['items']:
            fields(item, columns)
            for key, item_value in item.items():
                if key in ('pid', 'working_set_bytes'):
                    if type(item_value) is not int or item_value < 0:
                        raise ValueError()
                elif key == 'internal':
                    if type(item_value) is not bool:
                        raise ValueError()
                elif not isinstance(item_value, str) or len(item_value) > 256 or '\x00' in item_value:
                    raise ValueError()
    return value
