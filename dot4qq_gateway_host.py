"""Bind the companion plugins to an operator-configured message runtime."""

from dataclasses import dataclass
from importlib import import_module
import os
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class GatewayHost:
    module: str
    logger: Any
    event_filter: Any
    context: type
    plugin: type
    ready: Callable
    data_dir: Path
    channel_version: str

    def message_components(self):
        return import_module(self.module + '.api.message_components')

    def media_directory(self):
        path = Path(os.environ.get('DOT4QQ_GATEWAY_MEDIA_DIR', ''))
        if not path.is_absolute() or not path.is_dir():
            raise ValueError('set_DOT4QQ_GATEWAY_MEDIA_DIR_to_the_runtime_download_directory')
        return path


def load_host():
    module = os.environ.get('DOT4QQ_GATEWAY_MODULE', '').strip()
    hook = os.environ.get('DOT4QQ_GATEWAY_READY_HOOK', '').strip()
    if not module or not all(part.isidentifier() for part in module.split('.')) or not hook.isidentifier():
        raise RuntimeError('configure_DOT4QQ_GATEWAY_MODULE_and_DOT4QQ_GATEWAY_READY_HOOK')
    sdk = import_module(module + '.api')
    event_filter = import_module(module + '.api.event').filter
    plugins = import_module(module + '.api.star')
    ready = getattr(event_filter, hook, None)
    if not callable(ready):
        raise RuntimeError('gateway_ready_hook_unavailable')
    data_dir = Path(os.environ.get('DOT4QQ_GATEWAY_DATA_DIR', '/data/dot4qq-gateway'))
    if not data_dir.is_absolute():
        raise RuntimeError('gateway_data_directory_must_be_absolute')
    version = os.environ.get('DOT4QQ_WEIXIN_CHANNEL_VERSION', module)
    return GatewayHost(module, sdk.logger, event_filter, plugins.Context, plugins.Star, ready, data_dir, version)
