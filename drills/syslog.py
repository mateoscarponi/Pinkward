"""Inbound syslog for detection drills.

A SIEM, a sensor or a log forwarder sends its alerts here as plain syslog (RFC 5424 or the older
RFC 3164 format, over UDP or TCP). Any message that contains ``PINKWARD-DRILL <token>`` confirms
that drill as detected. A line with ``PINKWARD-DECOY <token> <address>``, from the organization's
own web server, is a touch of a tripwire (ADR 0031). Nothing else is stored.

Syslog has no authentication, so three things keep it honest:

* only sources inside ``DRILL_SYSLOG_SOURCES`` (loopback by default) are read at all;
* a drill token is 64 random bits that appear only in the drill traffic and in your own alerts;
* only drills still waiting for their alert can be confirmed, and each one only once.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor

from django.conf import settings
from django.db import close_old_connections, connections

from core import ratelimit
from intel import tripwires

from . import services
from .models import Drill

logger = logging.getLogger(__name__)
MAX_MESSAGE = 8192


def allowed_sources() -> list:
    networks = []
    for value in settings.DRILL_SYSLOG_SOURCES:
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            logger.warning("Ignoring invalid DRILL_SYSLOG_SOURCES entry %r", value)
    return networks


def is_allowed(source: str, networks) -> bool:
    try:
        address = ipaddress.ip_address(source)
    except ValueError:
        return False
    return any(address in network for network in networks if network.version == address.version)


def handle_message(raw: bytes, source: str, networks) -> int:
    """Confirm the drills named in one syslog message. Returns how many were confirmed."""
    if not is_allowed(source, networks):
        return 0
    # Apart from the drills: a flood on a fake page must not hide the alert of a drill.
    is_decoy = b"PINKWARD-DECOY " in raw[:MAX_MESSAGE]
    bucket = "decoy-syslog" if is_decoy else "drill-syslog"
    if not ratelimit.hit(f"{bucket}:{source}", limit=600, window_seconds=60):
        return 0
    # Receiver threads must drop stale connections, but never inside a transaction: there,
    # closing would break the caller's connection (PostgreSQL really closes it; in-memory SQLite
    # ignores the close, which is why only PostgreSQL showed it).
    outside_transaction = not connections["default"].in_atomic_block
    if outside_transaction:
        close_old_connections()
    confirmed = 0
    try:
        if is_decoy:
            tripwires.from_log(raw[:MAX_MESSAGE].decode("utf-8", errors="replace"))
            return 0
        for token in services.tokens_in(raw[:MAX_MESSAGE]):
            drill = Drill.objects.filter(token=token, status=Drill.Status.LAUNCHED).first()
            if drill is not None:
                drill = services.confirm(drill, detected=True, source=Drill.Source.SYSLOG)
                confirmed += drill.status == Drill.Status.DETECTED
    finally:
        if outside_transaction:
            connections.close_all()  # receiver threads must not keep connections open
    return confirmed


def split_frames(buffer: bytes) -> tuple[list[bytes], bytes]:
    """Split a TCP stream into messages: octet counting (RFC 6587) or one message per line."""
    messages = []
    while buffer:
        head, space, rest = buffer.partition(b" ")
        if space and head.isdigit() and len(head) <= 5:
            size = int(head)
            if len(rest) < size:
                break
            messages.append(rest[:size])
            buffer = rest[size:]
            continue
        line, newline, rest = buffer.partition(b"\n")
        if not newline:
            if len(buffer) > MAX_MESSAGE:
                messages.append(buffer[:MAX_MESSAGE])
                buffer = b""
            break
        messages.append(line.rstrip(b"\r"))
        buffer = rest
    return [m for m in messages if m.strip()], buffer


# One worker thread handles every message, in the order received: confirmations are rare, and
# one writer at a time keeps the audit chain's appends from contending (ADR 0008).
WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="drill-syslog")


class UdpReceiver(asyncio.DatagramProtocol):
    def __init__(self, networks):
        self.networks = networks

    def datagram_received(self, data, addr):
        asyncio.get_running_loop().run_in_executor(
            WORKER, handle_message, data[:MAX_MESSAGE], addr[0], self.networks
        )


class TcpReceiver(asyncio.Protocol):
    def __init__(self, networks):
        self.networks = networks
        self.buffer = b""
        self.source = ""
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport
        self.source = transport.get_extra_info("peername")[0]
        if not is_allowed(self.source, self.networks):
            transport.close()

    def data_received(self, data):
        self.buffer += data
        messages, self.buffer = split_frames(self.buffer)
        loop = asyncio.get_running_loop()
        for message in messages:
            loop.run_in_executor(WORKER, handle_message, message, self.source, self.networks)
        if len(self.buffer) > 4 * MAX_MESSAGE:
            self.transport.close()


async def serve(host: str, port: int, *, udp: bool = True, tcp: bool = True):
    loop = asyncio.get_running_loop()
    networks = allowed_sources()
    servers = []
    if tcp:
        servers.append(await loop.create_server(lambda: TcpReceiver(networks), host, port))
    if udp:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: UdpReceiver(networks), local_addr=(host, port)
        )
        servers.append(transport)
    return servers
