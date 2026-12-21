"""Recorded answers for the training scenario's check of a whole network (ADR 0011).

The office network of Saltmarsh Logistics (192.0.2.0/24, a documentation range) holds two
services nobody listed: a build server left on a web port and a remote screen-sharing service.
The recorded prober never opens a socket, but every probe still asks the egress guard first and is
written to the probe log, exactly like a real one: scope, signed level, window, protected packs,
rate and the emergency stop all apply.
"""

from __future__ import annotations

from datetime import UTC, datetime, time

from django.utils import timezone

from inventory.importers import clean_text

from .models import Level, Probe
from .probes import HTTP_PORTS, HTTPS_PORTS, Seen

# (address, port) -> (banner, product from one HTTP request or "")
SERVICES = {
    ("192.0.2.3", 8080): ("", "Jenkins 2.440 build server"),
    ("192.0.2.5", 5900): ("RFB 003.008", ""),
}
WEB_PORTS = frozenset(HTTP_PORTS + HTTPS_PORTS)  # the ports validation.probes.identify asks
PROBES_PER_MINUTE = 300


class RecordedProber:
    """The level-1 probes of ``validation.probes``, answered from ``SERVICES``."""

    def tcp_connect(self, guard, ip: str, port: int, *, protected=False) -> tuple[str, str]:
        grant = guard.authorize(
            ip, port, level=Level.SAFE_ACTIVE, action="tcp", protected=protected
        )
        if (ip, port) not in SERVICES:
            guard.record(grant, Probe.Outcome.CLOSED, action="tcp", level=Level.SAFE_ACTIVE)
            return Probe.Outcome.CLOSED, ""
        banner = clean_text(SERVICES[(ip, port)][0], 256)
        guard.record(
            grant, Probe.Outcome.OPEN, action="tcp", level=Level.SAFE_ACTIVE, detail=banner
        )
        return Probe.Outcome.OPEN, banner

    def identify(self, guard, ip: str, port: int):
        if port not in WEB_PORTS:
            return None
        grant = guard.authorize(ip, port, level=Level.SAFE_ACTIVE, action="http-identify")
        product = SERVICES.get((ip, port), ("", ""))[1]
        guard.record(
            grant,
            Probe.Outcome.OPEN,
            action="http-identify",
            level=Level.SAFE_ACTIVE,
            detail=f"HTTP 200 {product}"[:255],
        )
        return Seen(product, "HTTP 200")


def record_training_sweep(organization) -> bool:
    """The scenario's first check of its office network, once, at the demo's 14:02 UTC so the
    signed window is open whenever the data are loaded. Returns False if it already ran."""
    from scopes.models import Scope

    from .engine import execute_run, start_sweep
    from .models import TestRun

    scope = organization.scopes.active().filter(kind=Scope.Kind.CIDR, value="192.0.2.0/24").first()
    if scope is None or TestRun.objects.filter(scope=scope, kind=TestRun.Kind.SWEEP).exists():
        return False
    policy = getattr(scope, "testing_policy", None)
    if policy is None or not policy.is_signed:
        return False
    # The scenario's rules allow 300 probes a minute (load_training_data signs them so); a database
    # loaded before the check existed still has the old default.
    if policy.max_probes_per_minute < PROBES_PER_MINUTE:
        policy.max_probes_per_minute = PROBES_PER_MINUTE
        policy.sign(policy.signed_by)
        policy.save()
    moment = datetime.combine(timezone.now().date(), time(14, 2), tzinfo=UTC)
    run = start_sweep(scope, user=None)
    execute_run(run, sleep=lambda _: None, prober=RecordedProber(), now=moment)
    return True
