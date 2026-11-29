"""Inbound syslog that confirms detection drills (iteration 10 review)."""

import asyncio
import socket

import pytest
from django.core.management import call_command
from django.db import connections
from django.utils import timezone

from drills import syslog
from drills.models import Drill
from inventory.models import Asset
from tests.test_inventory_import import verified_scope

LOOPBACK = syslog.allowed_sources()


@pytest.fixture
def drill(member):
    _, org, _ = member()
    scope = verified_scope(org, "192.0.2.0/24")
    now = timezone.now()
    asset = Asset.objects.create(
        organization=org,
        scope=scope,
        ip="192.0.2.10",
        port=6379,
        fingerprint_id="redis",
        first_seen=now,
        last_seen=now,
    )
    return Drill.objects.create(
        organization=org,
        asset=asset,
        fingerprint_id="redis",
        rule_ref="suricata:1018003",
        techniques=["T1190"],
        mode="network",
    )


def test_sources_default_to_loopback_and_ignore_bad_entries(settings):
    assert syslog.is_allowed("127.0.0.1", LOOPBACK)
    assert syslog.is_allowed("::1", LOOPBACK)
    assert not syslog.is_allowed("203.0.113.5", LOOPBACK)
    assert not syslog.is_allowed("not-an-ip", LOOPBACK)
    settings.DRILL_SYSLOG_SOURCES = ["198.51.100.0/24", "nonsense"]
    networks = syslog.allowed_sources()
    assert syslog.is_allowed("198.51.100.20", networks)
    assert not syslog.is_allowed("127.0.0.1", networks)


@pytest.mark.django_db
def test_messages_confirm_launched_drills_once(drill):
    rfc5424 = (
        f"<134>1 2026-11-29T10:00:38Z sensor suricata - - - [1:1018003:1] alert "
        f"BREAKWATER-DRILL {drill.token}"
    ).encode()
    assert syslog.handle_message(rfc5424, "203.0.113.5", LOOPBACK) == 0  # source not allowed
    drill.refresh_from_db()
    assert drill.status == Drill.Status.LAUNCHED
    assert syslog.handle_message(rfc5424, "127.0.0.1", LOOPBACK) == 1
    drill.refresh_from_db()
    assert drill.status == Drill.Status.DETECTED
    assert drill.detection_source == Drill.Source.SYSLOG
    assert syslog.handle_message(rfc5424, "127.0.0.1", LOOPBACK) == 0  # only once
    assert (
        syslog.handle_message(b"<134>BREAKWATER-DRILL 0123456789abcdef", "127.0.0.1", LOOPBACK) == 0
    )


@pytest.mark.django_db
def test_rate_limit_per_source(drill, monkeypatch):
    monkeypatch.setattr(syslog.ratelimit, "hit", lambda *a, **k: False)
    assert (
        syslog.handle_message(f"BREAKWATER-DRILL {drill.token}".encode(), "127.0.0.1", LOOPBACK)
        == 0
    )


def test_tcp_framing():
    messages, rest = syslog.split_frames(b"<134>first line\r\n<134>second\n<13")
    assert messages == [b"<134>first line", b"<134>second"]
    assert rest == b"<13"
    messages, rest = syslog.split_frames(b"11 <134>hello!9 <13>part")
    assert messages == [b"<134>hello!"]
    assert rest == b"9 <13>part"  # incomplete: waits for one more byte
    messages, rest = syslog.split_frames(b"x" * (syslog.MAX_MESSAGE + 5))
    assert len(messages) == 1
    assert rest == b""


def _statuses():
    try:
        return set(Drill.objects.values_list("status", flat=True))
    finally:
        connections.close_all()


# The in-memory SQLite test database ignores connection.close() (closing would drop it), so the
# receiver's worker threads leave connections for the garbage collector. PostgreSQL closes them.
@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.django_db(transaction=True)
def test_udp_and_tcp_receivers_confirm_drills(drill):
    second = Drill.objects.create(
        organization=drill.organization,
        asset=drill.asset,
        fingerprint_id="redis",
        rule_ref="x",
        techniques=["T1190"],
        mode="event",
    )

    async def scenario():
        (udp,) = await syslog.serve("127.0.0.1", 0, tcp=False)
        (tcp,) = await syslog.serve("127.0.0.1", 0, udp=False)
        udp_port = udp.get_extra_info("sockname")[1]
        tcp_port = tcp.sockets[0].getsockname()[1]
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.sendto(
            f"<134>alert BREAKWATER-DRILL {drill.token}".encode(), ("127.0.0.1", udp_port)
        )
        sender.close()
        _, writer = await asyncio.open_connection("127.0.0.1", tcp_port)
        message = f"<134>1 - sensor suricata - - - BREAKWATER-DRILL {second.token}".encode()
        writer.write(str(len(message)).encode() + b" " + message)
        await writer.drain()
        for _ in range(100):
            await asyncio.sleep(0.05)
            statuses = await asyncio.to_thread(_statuses)
            if statuses == {Drill.Status.DETECTED}:
                break
        writer.close()
        udp.close()
        tcp.close()
        await tcp.wait_closed()

    asyncio.run(scenario())
    assert set(Drill.objects.values_list("status", flat=True)) == {Drill.Status.DETECTED}


def test_management_command_starts_the_receiver(monkeypatch):
    from drills.management.commands import drill_syslog

    started = {}

    async def fake_serve(host, port):
        started["at"] = (host, port)

    class Event:
        async def wait(self):
            return None

    monkeypatch.setattr(drill_syslog, "serve", fake_serve)
    monkeypatch.setattr(drill_syslog.asyncio, "Event", Event)
    call_command("drill_syslog", "--host", "127.0.0.1", "--port", "5514")
    assert started["at"] == ("127.0.0.1", 5514)
