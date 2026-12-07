"""Best-effort native QQ typing hints after a real authorized prepare call."""
from __future__ import annotations

import asyncio
import math
import re
import time


class TypingOutputWorker:
    refresh_seconds = 8
    failure_backoff_seconds = 60

    def __init__(self, bridge, *, clock=time.monotonic):
        self.bridge, self.clock = bridge, clock
        self.next_send = self.cooldown_until = 0
        self.accepted = self.failures = 0
        with bridge._db() as connection:
            connection.execute("INSERT OR REPLACE INTO bridge_meta(key,value) VALUES('typing_worker_started',?)",
                (str(time.time()),))

    async def tick(self, session):
        if self.clock() < self.cooldown_until:
            return
        began = self.clock()
        value = await asyncio.wait_for(self.bridge._json(session, 'GET', '/bridge/typing'), 3)
        if (not isinstance(value, dict) or value.get('chat_id') != self.bridge.chat_id
                or type(value.get('enabled')) is not bool or type(value.get('active')) is not bool):
            raise ValueError('invalid_typing_status')
        if not value['enabled'] or not value['active']:
            return
        ttl = value.get('valid_for_seconds')
        if (not isinstance(value.get('activity_id'), str) or not re.fullmatch(r'typing_[0-9a-f]{32}', value['activity_id'])
                or type(ttl) not in (int, float) or not math.isfinite(ttl) or not 0 < ttl <= 10):
            raise ValueError('invalid_typing_lease')
        if self.clock() < self.next_send:
            return
        bot = await asyncio.wait_for(self.bridge._bot(), 5)
        if bot is None or self.clock() - began >= ttl:
            return
        # NapCat's upstream SetInputStatus example uses event_type=1.
        # the OneBot endpoint passes the value through to OIDB 3284/1; its default 0 is
        # not evidence that clients display typing for that value.
        # No guessed stop code: stop refreshing and let QQ expire the hint.
        self.next_send = self.clock() + self.refresh_seconds
        result = await asyncio.wait_for(bot.call_action('set_input_status', user_id=int(self.bridge.qq_owner),
            event_type=1, self_id=self.bridge.qq_bot), 3)
        # aiocqhttp can return the unwrapped empty data object on success.
        if (not isinstance(result, dict) or result.get('status', 'ok') != 'ok'
                or result.get('retcode', 0) != 0):
            raise ValueError('typing_action_rejected')
        self.accepted += 1
        from logging import getLogger
        logger = getLogger('dot4qq.gateway')
        logger.info('[Dot4QQ] Typing action acknowledged')

    async def step(self, session):
        try:
            await self.tick(session)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            from logging import getLogger
            logger = getLogger('dot4qq.gateway')
            self.failures += 1
            self.cooldown_until = self.clock() + self.failure_backoff_seconds
            logger.warning('[Dot4QQ] Typing hint unavailable error=%s', type(exc).__name__)

    async def run(self, session):
        while True:
            await self.step(session)
            await asyncio.sleep(2)
