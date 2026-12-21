"""Parsers for exposure data. They only parse; storing goes through the scope lock.

Every value from a file is untrusted: text is reduced to printable characters and truncated,
addresses and ports are validated, and nothing is ever evaluated.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
TRANSPORTS = {"tcp", "udp"}


class ImportFormatError(ValueError):
    """The file is not in the expected format at all."""


@dataclass(frozen=True)
class Row:
    ip: str
    port: int
    transport: str = "tcp"
    protocol: str = ""
    vendor: str = ""
    product: str = ""
    version: str = ""
    hostname: str = ""
    country: str = ""
    observed_at: datetime | None = None
    banner: str = ""
    cves: tuple[str, ...] = ()


@dataclass(frozen=True)
class RowError:
    line: int
    reason: str


def clean_text(value: object, limit: int) -> str:
    """Keep printable characters only, collapse whitespace and truncate."""
    text = "" if value is None else str(value)
    text = "".join(ch if not unicodedata.category(ch).startswith("C") else " " for ch in text)
    return " ".join(text.split())[:limit]


def parse_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError("invalid IP address") from exc


def parse_port(value: str) -> int:
    try:
        port = int(str(value).strip())
    except ValueError as exc:
        raise ValueError("invalid port") from exc
    if not 0 < port < 65536:
        raise ValueError("port out of range")
    return port


def parse_time(value: str | None) -> datetime | None:
    if not value or not str(value).strip():
        return None
    raw = str(value).strip().replace("Z", "+00:00")
    for parser in (datetime.fromisoformat, lambda v: datetime.strptime(v, "%Y-%m-%d %H:%M:%S")):
        try:
            parsed = parser(raw)
        except ValueError:
            continue
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    raise ValueError("invalid timestamp")


def parse_cves(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    items = [item.strip().upper() for item in re.split(r"[;,\s]+", value) if item.strip()]
    if any(not CVE_ID.match(item) for item in items):
        raise ValueError("invalid CVE identifier")
    return tuple(dict.fromkeys(items))


def decode_upload(data: bytes) -> io.StringIO:
    # Windows PowerShell writes UTF-16 when a command's output goes to a file.
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return io.StringIO(data.decode(encoding, errors="replace"), newline="")


def _reader(stream: io.TextIOBase, required: set[str]) -> csv.DictReader:
    reader = csv.DictReader(stream)
    fields = {name.strip().lower() for name in (reader.fieldnames or [])}
    missing = required - fields
    if missing:
        raise ImportFormatError(f"missing required columns: {', '.join(sorted(missing))}")
    reader.fieldnames = [name.strip().lower() for name in reader.fieldnames]
    return reader


def parse_shadowserver(stream: io.TextIOBase) -> Iterator[Row | RowError]:
    """Shadowserver scan reports, including the Accessible ICS report (research R3.5)."""
    reader = _reader(stream, {"timestamp", "ip", "port"})
    for line, record in enumerate(reader, start=2):
        try:
            transport_field = (record.get("protocol") or "").strip().lower()
            transport = transport_field if transport_field in TRANSPORTS else "tcp"
            names = [record.get("tag") or ""]
            if transport_field and transport_field not in TRANSPORTS:
                names.append(transport_field)
            yield Row(
                ip=parse_ip(record.get("ip") or ""),
                port=parse_port(record.get("port") or ""),
                transport=transport,
                protocol=clean_text(";".join(n for n in names if n), 80).lower(),
                vendor=clean_text(record.get("device_vendor"), 120),
                product=clean_text(record.get("device_model") or record.get("device_type"), 120),
                version=clean_text(record.get("device_version"), 80),
                hostname=clean_text(record.get("hostname"), 253).lower(),
                country=clean_text(record.get("geo"), 2).upper(),
                observed_at=parse_time(record.get("timestamp")),
            )
        except ValueError as exc:
            yield RowError(line, str(exc))


def parse_inventory(stream: io.TextIOBase) -> Iterator[Row | RowError]:
    """The platform's own CSV format (see ``examples/inventory-template.csv``)."""
    reader = _reader(stream, {"ip", "port"})
    for line, record in enumerate(reader, start=2):
        try:
            transport = (record.get("transport") or "tcp").strip().lower()
            if transport not in TRANSPORTS:
                raise ValueError("transport must be tcp or udp")
            yield Row(
                ip=parse_ip(record.get("ip") or ""),
                port=parse_port(record.get("port") or ""),
                transport=transport,
                protocol=clean_text(record.get("protocol"), 80).lower(),
                vendor=clean_text(record.get("vendor"), 120),
                product=clean_text(record.get("product"), 120),
                version=clean_text(record.get("version"), 80),
                hostname=clean_text(record.get("hostname"), 253).lower(),
                country=clean_text(record.get("country"), 2).upper(),
                observed_at=parse_time(record.get("observed_at")),
                banner=clean_text(record.get("banner"), 256),
                cves=parse_cves(record.get("cves")),
            )
        except ValueError as exc:
            yield RowError(line, str(exc))


PARSERS = {"shadowserver": parse_shadowserver, "inventory": parse_inventory}
