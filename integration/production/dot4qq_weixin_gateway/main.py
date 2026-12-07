"""Official personal-Weixin ingress to the original Ruby. No model/provider is used."""
from __future__ import annotations
import asyncio
import hashlib
import json
import logging
import os
import sqlite3
from collections import Counter
from pathlib import Path
import aiohttp
from typing import Any
from dot4qq_gateway_host import load_host
from .binding import Binding, FAMILY_ADAPTER_PREFIX, FAMILY_SLOT, identifier
from .media import ITEM_KINDS, checked_outbound, prepare_outbound_items, received_attachments
from .permissions import MAX_WIRE_BYTES, MediaPermissions, require_family_host_isolation, shared_ruby_trial_allowed
from .state import Spool, capture_pairing, js


host = load_host()
logger, filter = host.logger, host.event_filter
Context, Star = host.context, host.plugin


SHARED_STATE = host.data_dir / 'weixin'
SHARED_ENDPOINT = 'http://weixin-mcp:8000'


class BridgeResponseError(RuntimeError):
    def __init__(self, status):
        super().__init__('weixin_backend_rejected')
        self.status = status


class CredentialLogFilter(logging.Filter):
    def filter(self, record):
        # Upstream QR/error/debug records may contain URLs or credential-bearing payloads.
        if 'weixin_oc' in str(record.pathname).lower():
            return False
        rendered = record.getMessage().lower()
        return not any(value in rendered for value in ('weixin_oc', 'context_token', 'bot_token', 'ilink_bot_token'))


def private_settings(path):
    try:
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= 1024:
            data = json.loads(path.read_text(encoding='utf-8'))
            if isinstance(data, dict) and isinstance(data.get('bridge_token'), str):
                return data
    except (OSError, ValueError):
        pass
    return {}


class WeixinConnection:
    def __init__(self, context, family_directory=None):
        self.context = context
        self._task = None; self._http = None; self._platform = None
        self._guard = asyncio.Lock(); self._wake = asyncio.Event(); self.spool = None
        self.token = ''
        self.active = True
        self.shared_ruby_trial = False
        self.family_media_enabled = False
        self.family_documents_enabled = False
        self.role = 'owner' if family_directory is None else 'family'
        if family_directory is None:
            self._configure()
        else:
            self._configure_family(family_directory)

    def _configure_family(self, directory):
        slot = directory.name
        settings = private_settings(directory / 'gateway.private.json')
        self.enabled = True
        self.active = False
        self.family_media_enabled = settings.get('media_enabled') is True
        self.family_documents_enabled = settings.get('documents_enabled') is True
        self.adapter_id = FAMILY_ADAPTER_PREFIX + slot
        self.token = settings.get('bridge_token', '')
        self.binding_path = str(directory / 'binding/binding.private.json')
        self.pairing_path = str(directory / 'binding/pairing.private.json')
        self.endpoint = f'http://weixin-family-{slot}:8000'
        self._configure_spool(directory / 'spool.sqlite3', self.endpoint)
        if settings.get('enabled') is True and self.ready:
            try:
                binding = self.binding()
                self.shared_ruby_trial = shared_ruby_trial_allowed(self.binding_path, binding)
                if not self.shared_ruby_trial:
                    require_family_host_isolation()
            except (ValueError, OSError):
                logger.warning('[Dot4QQ-Weixin] family_binding_unavailable')
            except RuntimeError:
                logger.warning('[Dot4QQ-Weixin] family_host_isolation_unavailable')
            else:
                self.active = True
                if self.family_media_enabled and self.family_documents_enabled:
                    logger.info('[Dot4QQ-Weixin] family documents enabled')

    def _configure(self):
        enabled = os.getenv('DOT4QQ_WEIXIN_ENABLED')
        if enabled is None:
            # The shared instance loads only this plugin's private settings from its data volume.
            config = SHARED_STATE / 'gateway.private.json'
            self.enabled = config.exists() or config.is_symlink()
            if not self.enabled:
                return
            self.adapter_id = 'ruby-weixin'
            self.binding_path = str(SHARED_STATE / 'binding/binding.private.json')
            self.pairing_path = str(SHARED_STATE / 'binding/pairing.private.json')
            self.endpoint = SHARED_ENDPOINT
            self.token = private_settings(config).get('bridge_token', '')
            self._configure_spool(SHARED_STATE / 'spool.sqlite3', SHARED_ENDPOINT)
            return

        self.enabled = enabled == '1'
        if not self.enabled:
            return
        self.adapter_id = os.getenv('DOT4QQ_WEIXIN_ADAPTER_ID', '')
        self.binding_path = os.getenv('DOT4QQ_WEIXIN_BINDING', '')
        self.pairing_path = os.getenv('DOT4QQ_WEIXIN_PAIRING', '')
        self.token = os.getenv('DOT4QQ_WEIXIN_BRIDGE_TOKEN', '')
        self.endpoint = os.getenv('DOT4QQ_WEIXIN_BACKEND_URL', 'http://mcp:8000').rstrip('/')
        self._configure_spool(os.getenv('DOT4QQ_WEIXIN_SPOOL', str(SHARED_STATE / 'spool.sqlite3')), 'http://mcp:8000')

    def _configure_spool(self, spool_path, expected_endpoint):
        self.ready = (bool(self.adapter_id) and bool(self.binding_path) and len(self.token) >= 32
                      and self.token != os.getenv('DOT4QQ_BRIDGE_TOKEN') and self.endpoint == expected_endpoint)
        if not self.ready:
            logger.error('[Dot4QQ-Weixin] invalid_private_gateway_configuration'); return
        self.spool = Spool(spool_path)

    def binding(self):
        binding = Binding.load(self.binding_path)
        if binding.role != self.role or binding.adapter_id != self.adapter_id:
            raise ValueError('weixin_adapter_role_or_identity_mismatch')
        if self.shared_ruby_trial and not shared_ruby_trial_allowed(self.binding_path, binding):
            raise ValueError('weixin_shared_ruby_trial_revoked')
        return binding

    def media_permissions(self, binding):
        if self.role == 'family' and not self.family_media_enabled:
            return MediaPermissions()
        return MediaPermissions.load(self.binding_path, binding.generation, role=binding.role,
                                     family_documents=self.family_documents_enabled)

    async def initialize(self):
        if self.enabled and self.active and self.spool is not None and (self._task is None or self._task.done()):
            self._task = asyncio.create_task(self._worker(), name='dot4qq-weixin-gateway')

    async def on_message(self, event: Any):
        if (not self.enabled or event.get_platform_name() != 'weixin_oc'
                or str(event.get_self_id()) != self.adapter_id):
            return
        # No unbound user, group, or unsupported message falls through to the host model.
        event.stop_event()
        if self.spool is None or not event.is_private_chat():
            return
        try:
            raw = event.message_obj.raw_message
            platform = event.platform
            if (not isinstance(raw, dict) or platform.meta().name != 'weixin_oc'
                    or platform.meta().id != self.adapter_id or not platform.token or not platform.account_id):
                return
            if any(raw.get(key) for key in ('group_id', 'room_id', 'chatroom_id', 'group_name')):
                return
            if type(raw.get('message_type')) is not int or raw['message_type'] != 1:
                return
            sender = identifier(raw.get('from_user_id'))
            session = identifier(str(event.message_obj.session_id))
            account = identifier(str(platform.account_id))
            if sender != str(event.get_sender_id()) or session != sender:
                return
            if raw.get('to_user_id') and raw['to_user_id'] != account:
                return
            # A missing native ID must not become a freshly generated adapter UUID on replay.
            mid = identifier(str(raw.get('message_id') or raw.get('msg_id') or ''))
            items = raw.get('item_list')
            if not isinstance(items, list) or not 1 <= len(items) <= 16:
                return
            if any(not isinstance(item, dict) or type(item.get('type')) is not int
                   or item['type'] not in (1, *ITEM_KINDS) or item.get('ref_msg') for item in items):
                return
            text_items = [item.get('text_item') for item in items if item['type'] == 1]
            if any(not isinstance(item, dict) or not isinstance(item.get('text'), str) for item in text_items):
                return
            body = ''.join(item['text'] for item in text_items)
            media_items = [item for item in items if item['type'] in ITEM_KINDS]
            if len(body) > 4000 or (not body.strip() and not media_items):
                return
            try:
                binding = self.binding()
            except (ValueError, OSError):
                if not media_items and not Path(self.binding_path).exists() and self.pairing_path:
                    capture_pairing(self.pairing_path, adapter_id=self.adapter_id, account_id=account,
                        user_id=sender, session_id=session, message=body)
                return
            if not self.active or not binding.matches(dict(adapter_id=self.adapter_id, account_id=account, user_id=sender,
                                       session_id=session, generation=binding.generation)):
                return
            context_token = raw.get('context_token')
            if not isinstance(context_token, str) or not 1 <= len(context_token) <= 8192:
                return
            attachments = []
            if media_items:
                attachments = await asyncio.to_thread(received_attachments, media_items,
                    getattr(event.message_obj, 'message', []), self.media_permissions(binding), host=host)
                if self.binding() != binding or platform.account_id != binding.account_id:
                    return
            self._platform = platform
            self.spool.enqueue(binding, mid, body if body.strip() else '', context_token, attachments)
            self._wake.set()
            await self.initialize()
        except (ValueError, TypeError, AttributeError, OSError):
            logger.warning('[Dot4QQ-Weixin] inbound_rejected')

    async def _json(self, action, payload):
        if self._http is None or self._http.closed:
            self._http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20), json_serialize=js)
        async with self._http.post(self.endpoint + '/weixin/bridge/' + action, json=payload,
                headers={'Authorization': 'Bearer ' + self.token}, allow_redirects=False) as response:
            if response.status != 200:
                raise BridgeResponseError(response.status)
            raw = bytearray()
            cap = MAX_WIRE_BYTES if action == 'claim' else 32768
            async for chunk in response.content.iter_chunked(65536):
                if len(raw) + len(chunk) > cap:
                    raise ValueError('invalid_weixin_backend_response')
                raw.extend(chunk)
            result = json.loads(raw)
            if not isinstance(result, dict):
                raise ValueError('invalid_weixin_backend_response')
            return result

    def _find_platform(self, binding):
        manager = getattr(self.context, 'platform_manager', None)
        platforms = manager.get_insts() if manager and hasattr(manager, 'get_insts') else getattr(manager, 'platform_insts', [])
        candidates = ([self._platform] if self._platform is not None else []) + list(platforms)
        for platform in candidates:
            if (platform.meta().name == 'weixin_oc' and platform.meta().id == binding.adapter_id
                    and str(getattr(platform, 'account_id', '')) == binding.account_id
                    and getattr(platform, 'token', None)):
                return platform
        return None

    async def recover_acks(self, binding):
        for row in self.spool.pending_acks():
            reply = json.loads(row['reply_json'])
            if not binding.matches(reply.get('route')):
                continue
            ack = json.loads(row['ack_json']) if row['ack_json'] else {
                'reply_id': reply['reply_id'], 'claim_token': reply['claim_token'], 'outcome': 'needs_review'}
            # A crash after starting the network call is ambiguous: ACK only, never resend.
            self.spool.result(reply['reply_id'], ack)
            await self._json('ack', ack)
            self.spool.acked(reply['reply_id'])

    async def drain_once(self):
        async with self._guard:
            if not self.active or not Path(self.binding_path).exists():
                return
            binding = self.binding()
            for row in self.spool.pending(binding.generation):
                payload = json.loads(row['payload'])
                attachments = payload.get('attachments', ())
                if not attachments or {item['kind'] for item in attachments} <= self.media_permissions(binding).receive:
                    try:
                        result = await self._json('incoming', payload)
                        if result.get('accepted') is not True:
                            raise ValueError('weixin_ingest_not_accepted')
                    except BridgeResponseError as exc:
                        if not attachments or exc.status not in (403, 413):
                            raise
                        logger.warning('[Dot4QQ-Weixin] inbound_media_rejected')
                self.spool.forwarded(binding.generation, row['message_id'])
            await self.recover_acks(binding)
            platform = self._find_platform(binding)
            if platform is None:
                return
            reply = (await self._json('claim', {})).get('reply')
            if reply is None:
                return
            if (not isinstance(reply, dict) or reply.get('channel') != 'weixin' or reply.get('chat_id') != binding.chat_id
                    or (self.role == 'family' and not self.family_media_enabled and 'attachments' in reply)
                    or not binding.matches(reply.get('route')) or not isinstance(reply.get('text'), str)
                    or len(reply['text']) > 4000 or (not reply['text'].strip() and 'attachments' not in reply)
                    or reply.get('client_id') != hashlib.sha256(reply['reply_id'].encode()).hexdigest()[:32]):
                raise ValueError('weixin_reply_route_rejected')
            if self.binding() != binding:
                raise ValueError('weixin_binding_changed_before_send')
            if not self.spool.start(reply):
                await self.recover_acks(binding); return
            ack = {'reply_id': reply['reply_id'], 'claim_token': reply['claim_token'], 'outcome': 'needs_review'}
            context_token = self.spool.context(binding.generation, reply['message_id'])
            try:
                if self._find_platform(binding) is not platform:
                    raise ValueError('weixin_account_changed_before_send')
                verified_token = platform.token
                if not context_token:
                    raise ValueError('weixin_context_unavailable')
                items = [{'type': 1, 'text_item': {'text': reply['text']}}] if reply['text'] else []
                if 'attachments' in reply:
                    blobs = checked_outbound(reply['attachments'], self.media_permissions(binding))
                    items.extend(await prepare_outbound_items(platform, binding.user_id, blobs))
                    if (self.binding() != binding or self._find_platform(binding) is not platform
                            or platform.token != verified_token
                            or any(kind not in self.media_permissions(binding).send for kind, _, _ in blobs)):
                        raise ValueError('weixin_media_permission_changed_before_send')
                # Use the existing official adapter's authenticated client. No Hook or model.
                result = await platform.client.request_json('POST', 'ilink/bot/sendmessage',
                    payload={'base_info': {'channel_version': host.channel_version}, 'msg': {
                        'from_user_id': '', 'to_user_id': binding.user_id, 'client_id': reply['client_id'],
                        'message_type': 2, 'message_state': 2, 'context_token': context_token,
                        'item_list': items}},
                    token_required=True, headers={'Authorization': 'Bearer ' + verified_token})
                # The official adapter treats omitted status codes as zero, even
                # when a successful response includes message metadata.
                if not isinstance(result, dict):
                    raise ValueError('weixin_api_ack_missing')
                for key in ('ret', 'errcode'):
                    if key in result and (type(result[key]) is bool or str(result[key]) != '0'):
                        raise ValueError('weixin_api_rejected')
                ack['outcome'] = 'api_accepted'
                if isinstance(result.get('message_id'), (str, int)) and not isinstance(result.get('message_id'), bool):
                    ack['native_message_id'] = str(result['message_id'])
            except Exception:
                # Never log upstream exception text; it can embed credentials or response bodies.
                logger.warning('[Dot4QQ-Weixin] send_requires_review')
            self.spool.result(reply['reply_id'], ack)
            await self._json('ack', ack)
            self.spool.acked(reply['reply_id'])

    async def _worker(self):
        while True:
            self._wake.clear()
            try:
                await self.drain_once()
            except (ValueError, OSError, RuntimeError, sqlite3.Error, aiohttp.ClientError, asyncio.TimeoutError):
                logger.warning('[Dot4QQ-Weixin] deferred')
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=2)
            except asyncio.TimeoutError:
                pass

    async def terminate(self):
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        if self._http is not None:
            await self._http.close()


class Dot4QQWeixinBridge(Star):
    def __init__(self, context: Context):
        super().__init__(context)
        self.owner = WeixinConnection(context)
        self.family = {}
        root = SHARED_STATE / 'family'
        candidates = []
        if os.getenv('DOT4QQ_WEIXIN_ENABLED') != '0' and root.is_dir() and not root.is_symlink():
            for directory in root.iterdir():
                if not FAMILY_SLOT.fullmatch(directory.name) or directory.is_symlink() or not directory.is_dir():
                    continue
                try:
                    connection = WeixinConnection(context, family_directory=directory)
                    if connection.ready:
                        candidates.append(connection)
                except (OSError, ValueError, sqlite3.Error):
                    logger.warning('[Dot4QQ-Weixin] invalid_family_configuration')
        counts = Counter(connection.token for connection in candidates)
        for connection in candidates:
            if counts[connection.token] != 1 or connection.token == self.owner.token:
                logger.warning('[Dot4QQ-Weixin] duplicate_family_bridge_credential')
                continue
            self.family[connection.adapter_id] = connection
        # The upstream adapter uses the runtime logger, not the context proxy.
        self._filter = CredentialLogFilter() if self.owner.enabled or candidates else None
        if self._filter is not None:
            logging.getLogger(host.module).addFilter(self._filter)

    async def initialize(self):
        for connection in (self.owner, *self.family.values()):
            await connection.initialize()

    @host.ready()
    async def on_loaded(self):
        await self.initialize()

    @filter.event_message_type(filter.EventMessageType.ALL, priority=200)
    async def on_message(self, event: Any):
        if event.get_platform_name() != 'weixin_oc':
            return
        adapter_id = str(event.get_self_id())
        if adapter_id.startswith(FAMILY_ADAPTER_PREFIX):
            connection = self.family.get(adapter_id)
            if connection is None:
                event.stop_event()
                return
            await connection.on_message(event)
        else:
            await self.owner.on_message(event)

    async def terminate(self):
        try:
            await asyncio.gather(*(connection.terminate() for connection in (self.owner, *self.family.values())))
        finally:
            if self._filter is not None:
                logging.getLogger(host.module).removeFilter(self._filter)
