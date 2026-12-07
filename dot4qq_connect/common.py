from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

MAX_BODY = 64 * 1024
ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$')


class Fault(Exception):
    def __init__(self, code: str, status: int = 400):
        super().__init__(code)
        self.code, self.status = code, status


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Fault('duplicate_json_key')
        result[key] = value
    return result


def decode(raw: bytes) -> dict:
    if len(raw) > MAX_BODY:
        raise Fault('body_too_large', 413)
    try:
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_object,
                          parse_constant=lambda _: (_ for _ in ()).throw(Fault('non_finite_json')))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise Fault('invalid_json') from exc
    if not isinstance(data, dict):
        raise Fault('object_required')
    return data


def fields(data: dict, required: set[str], optional: set[str] | None = None) -> None:
    if not isinstance(data, dict) or not required.issubset(data) or set(data) - required - (optional or set()):
        raise Fault('unexpected_or_missing_fields')


def identifier(value: Any) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise Fault('invalid_identifier')
    return value


def integer(value: Any, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise Fault('integer_out_of_range')
    return value


def safe_text(value: Any, maximum: int = 80) -> str:
    if not isinstance(value, str) or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise Fault('invalid_text')
    return value


def validate_snapshot(data: dict) -> dict:
    """Closed schema: no arbitrary files, shell output, paths, hostnames or secrets."""
    fields(data, {'schema_version', 'collected_at', 'os', 'cpu_count', 'load_average', 'disks'})
    if data['schema_version'] != 1 or type(data['schema_version']) is not int:
        raise Fault('unsupported_snapshot_schema')
    safe_text(data['collected_at'], 40)
    fields(data['os'], {'system', 'release', 'machine'})
    for v in data['os'].values():
        safe_text(v, 120)
    integer(data['cpu_count'], 0, 65536)
    load = data['load_average']
    if load is not None and (not isinstance(load, list) or len(load) != 3 or any(
            type(v) not in (int, float) or not math.isfinite(v) or v < 0 for v in load)):
        raise Fault('invalid_load_average')
    disks = data['disks']
    if not isinstance(disks, list) or not 1 <= len(disks) <= 8:
        raise Fault('invalid_disk_list')
    labels = set()
    for disk in disks:
        fields(disk, {'label', 'total_bytes', 'used_bytes', 'free_bytes', 'error'})
        label = identifier(disk['label'])
        if label in labels:
            raise Fault('duplicate_disk_label')
        labels.add(label)
        if disk['error'] is not None:
            if disk['error'] != 'unavailable' or any(disk[k] is not None for k in ('total_bytes','used_bytes','free_bytes')):
                raise Fault('invalid_disk_error')
        else:
            for k in ('total_bytes', 'used_bytes', 'free_bytes'):
                integer(disk[k], 0, 2**63-1)
            if max(disk['used_bytes'], disk['free_bytes']) > disk['total_bytes']:
                raise Fault('invalid_disk_metrics')
    canonical(data)
    return data
