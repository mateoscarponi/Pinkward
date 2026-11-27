"""Import decoy logs as JSON Lines.

The parser accepts the field names used by Conpot's JSON logger in its current and earlier
event schemas, and a generic schema. Only metadata is kept: never payloads.

Generic schema, one JSON object per line::

    {"timestamp": "2026-11-20T10:00:00Z", "src_ip": "203.0.113.5", "src_port": 51515,
     "dst_port": 502, "protocol": "modbus", "event_type": "NEW_CONNECTION", "sensor": "plant-1"}
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

from inventory.importers import clean_text, parse_time


@dataclass(frozen=True)
class DecoyRecord:
    occurred_at: datetime
    src_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    event_type: str
    sensor: str


@dataclass(frozen=True)
class LineError:
    line: int
    reason: str


def _first(data: dict, *keys):
    for key in keys:
        if data.get(key) not in (None, ""):
            return data[key]
    return None


def _port(value) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def _source(data: dict) -> tuple[str | None, int | None]:
    remote = data.get("remote")
    if isinstance(remote, list | tuple) and remote:
        return str(remote[0]), _port(remote[1] if len(remote) > 1 else None)
    if isinstance(remote, str) and remote:
        host, _, port = remote.rpartition(":") if remote.count(":") == 1 else (remote, "", "")
        return host, _port(port)
    ip = _first(data, "src_ip", "source_ip", "remote_ip", "remote_address")
    return (str(ip) if ip else None), _port(_first(data, "src_port", "source_port", "remote_port"))


def parse_jsonl(lines) -> Iterator[DecoyRecord | LineError]:
    for number, raw in enumerate(lines, start=1):
        text = raw.strip() if isinstance(raw, str) else raw.decode("utf-8", "replace").strip()
        if not text:
            continue
        try:
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError("each line must be a JSON object")
            src_ip, src_port = _source(data)
            if not src_ip:
                raise ValueError("missing source address")
            address = str(ipaddress.ip_address(src_ip))
            when = parse_time(_first(data, "event_time", "timestamp", "time")) or datetime.now(UTC)
            yield DecoyRecord(
                occurred_at=when,
                src_ip=address,
                src_port=src_port,
                dst_port=_port(_first(data, "dst_port", "local_port", "destination_port")),
                protocol=clean_text(_first(data, "protocol", "data_type") or "", 40).lower(),
                event_type=clean_text(_first(data, "event_type", "type") or "", 40),
                sensor=clean_text(_first(data, "sensorid", "sensor_id", "sensor") or "", 80),
            )
        except (ValueError, json.JSONDecodeError) as exc:
            yield LineError(number, str(exc)[:120])
