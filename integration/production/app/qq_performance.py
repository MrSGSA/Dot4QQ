"""Bounded passive timings and opt-in offloading; no auth or result cache."""
from __future__ import annotations

import asyncio
import math
import os
import threading
import time
from collections import deque

from .qq_transport import trace


class ChatPerformance:
    def __init__(self):
        self.io_threads = os.getenv('DOT4QQ_CHAT_IO_THREADS_ENABLED', '0') == '1'
        self.timings_enabled = os.getenv('DOT4QQ_TOOL_TIMINGS_ENABLED', '0') == '1'
        self.timings = deque(maxlen=256)
        self.guard = threading.Lock()

    async def run_io(self, function, *args, **kwargs):
        # Callers retain their durable transactions, locks and live grant checks.
        # Cancellation does not imply the underlying operation was undone.
        if self.io_threads:
            return await asyncio.to_thread(function, *args, **kwargs)
        return function(*args, **kwargs)

    def record(self, tool, started, status):
        if not self.timings_enabled:
            return
        elapsed = round((time.monotonic() - started) * 1000, 3)
        with self.guard:
            self.timings.append((tool, elapsed, status))
        trace('mcp_tool_timing', tool=tool, elapsed_ms=elapsed, http_status=status)

    def summary(self):
        groups = {}
        with self.guard:
            snapshot = tuple(self.timings)
        for tool, elapsed, status in snapshot:
            group = groups.setdefault(tool, {'values': [], 'http_errors': 0})
            group['values'].append(elapsed)
            group['http_errors'] += status >= 400
        result = []
        for tool, group in sorted(groups.items()):
            values = sorted(group.pop('values'))
            def percentile(fraction):
                position = (len(values) - 1) * fraction
                low, high = math.floor(position), math.ceil(position)
                return round(values[low] + (values[high] - values[low]) * (position - low), 3)
            result.append({'tool': tool, 'count': len(values), 'p50_ms': percentile(.5),
                           'p95_ms': percentile(.95), 'http_errors': group['http_errors']})
        return {'enabled': self.timings_enabled, 'io_threads': self.io_threads,
                'capacity': self.timings.maxlen, 'retained_calls': len(snapshot),
                'tools': result, 'clock': 'process_monotonic',
                'scope': 'server_HTTP_only_not_host_scheduling_or_human_receipt',
                'reset_on_process_restart': True}
