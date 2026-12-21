"""The egress guard: the only way test code may open a network connection (ADR 0006).

Before *every* connection the guard checks, in this order, and refuses on the first failure:

1. testing is enabled for the instance and the organization has not pressed the emergency stop;
2. the destination address is public (documentation ranges only where training data are allowed);
3. if a host name is given, it is resolved again now and the address must be one of its answers;
4. the address lies inside an active CIDR scope of the organization whose signed policy allows
   the requested level, **or** the host name lies inside an active domain scope with such a
   policy and the connection is an HTTP check on port 80 or 443 (shared infrastructure rule).
   A policy that no longer matches the platform's signature allows nothing (ADR 0025);
5. the policy's daily window is open, and protected packs have a current maintenance exception;
6. the organization is within its probe rate.

Every decision is written to the probe log, including refusals, before anything is sent.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass

from django.conf import settings
from django.utils import timezone

from core import ratelimit
from scopes.models import Scope

from .models import Probe, TestingControl, TestingPolicy, TestRun

HTTP_PORTS = frozenset({80, 443})
# Why the answer is no. The probe log keeps these words.
NOT_AN_ADDRESS = "not an IP address"
NOT_PUBLIC = "non-public address"
NAME_MOVED = "host name no longer resolves to this address"
OUTSIDE = "outside the verified scopes allowed at this level"
CLOSED = "outside the testing window"
TOO_FAST = "probe rate limit reached"
PROTECTED_REFUSAL = "protected equipment without a maintenance exception"
BROKEN_RULES = "the rules of engagement do not match their signature"


class EgressDenied(Exception):
    """The guard refused a connection. Nothing was sent."""


class TestingStopped(EgressDenied):
    """The emergency stop or the instance switch is on; the whole run must end."""

    __test__ = False  # not a pytest test class


class WindowClosed(EgressDenied):
    """The signed testing window is closed; nothing more may be sent until it opens again."""


@dataclass(frozen=True)
class Grant:
    ip: str
    port: int
    hostname: str
    scope: Scope
    policy: TestingPolicy


def _reportable(address) -> bool:
    from scopes.validators import _is_documentation

    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_global and not address.is_multicast:
        return True
    return settings.ALLOW_DOCUMENTATION_RANGES and _is_documentation(ipaddress.ip_network(address))


def resolve(hostname: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return []
    return list(dict.fromkeys(str(ipaddress.ip_address(info[4][0])) for info in infos))


class Decider:
    """The rules alone: says yes, or raises why not. It writes nothing and connects to nothing.

    The guard below uses it before each connection of this platform, and ``gate`` to answer other
    programs (ADR 0030), so both always follow the same rules.
    """

    def __init__(self, organization, *, resolver=resolve, now=None):
        self.organization = organization
        self.resolver = resolver
        self.now = now
        self._scopes = None

    # -- helpers ----------------------------------------------------------------------------

    def _active_scopes(self) -> list[Scope]:
        if self._scopes is None:
            self._scopes = list(self.organization.scopes.active().select_related("testing_policy"))
        return self._scopes

    @staticmethod
    def _policy(scope: Scope) -> TestingPolicy | None:
        try:
            return scope.testing_policy
        except TestingPolicy.DoesNotExist:
            return None

    def stopped(self) -> bool:
        if not settings.ACTIVE_TESTING_ENABLED:
            return True
        control = TestingControl.objects.filter(organization=self.organization).first()
        return bool(control and control.stopped)

    # -- the decision -----------------------------------------------------------------------

    def decide(
        self, ip: str, port: int, *, level: int, action: str, hostname: str = "", protected=False
    ) -> Grant:
        if self.stopped():
            raise TestingStopped("Testing is stopped for this organization.")
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            raise EgressDenied(NOT_AN_ADDRESS) from None
        if not _reportable(address):
            raise EgressDenied(NOT_PUBLIC)
        if hostname and str(address) not in self.resolver(hostname):
            raise EgressDenied(NAME_MOVED)

        grant, refusal = None, OUTSIDE
        for scope in self._active_scopes():
            by_name = (
                hostname
                and scope.contains_hostname(hostname)
                and port in HTTP_PORTS
                and action.startswith("http")
            )
            policy = self._policy(scope)
            if policy is None or not (scope.contains_ip(str(address)) or by_name):
                continue
            if policy.effective_level() >= level:
                grant = Grant(str(address), port, hostname, scope, policy)
                break
            if policy.is_broken:
                refusal = BROKEN_RULES
        if grant is None:
            raise EgressDenied(refusal)

        now = self.now or timezone.now()
        if not grant.policy.in_window(now):
            raise WindowClosed(CLOSED)
        if protected and not grant.policy.protected_allowed(now):
            raise EgressDenied(PROTECTED_REFUSAL)
        rate = min(
            grant.policy.max_probes_per_minute, settings.ACTIVE_TESTING_MAX_PROBES_PER_MINUTE
        )
        if not ratelimit.hit(f"probes:{self.organization.pk}", limit=rate, window_seconds=60):
            raise EgressDenied(TOO_FAST)
        return grant


class EgressGuard(Decider):
    """The rules, for one run: each answer is written down before anything is sent."""

    def __init__(self, run: TestRun, *, resolver=resolve, now=None):
        super().__init__(run.organization, resolver=resolver, now=now)
        self.run = run

    def _log(self, outcome: str, *, ip="", port=None, hostname="", action="", level=0, detail=""):
        # The ip column only accepts addresses (PostgreSQL's inet type enforces it), but a refusal
        # of something that is not an address must still be logged: keep the value in the detail.
        try:
            address = str(ipaddress.ip_address(ip)) if ip else None
        except ValueError:
            address = None
            detail = f"{detail}: {str(ip)[:80]!r}"
        Probe.objects.create(
            run=self.run,
            ip=address,
            port=port,
            hostname=hostname[:253],
            action=action[:40],
            level=level,
            outcome=outcome,
            detail=detail[:255],
        )
        field = "probes_denied" if outcome == Probe.Outcome.DENIED else "probes_sent"
        setattr(self.run, field, getattr(self.run, field) + 1)

    def stopped(self) -> bool:
        # A run the emergency stop ended stays ended, even if testing is resumed a moment later.
        return super().stopped() or bool(
            self.run.pk
            and TestRun.objects.filter(pk=self.run.pk, status=TestRun.Status.STOPPED).exists()
        )

    def authorize(
        self, ip: str, port: int, *, level: int, action: str, hostname: str = "", protected=False
    ) -> Grant:
        try:
            return self.decide(
                ip, port, level=level, action=action, hostname=hostname, protected=protected
            )
        except EgressDenied as refusal:
            self._log(
                Probe.Outcome.DENIED,
                ip=ip,
                port=port,
                hostname=hostname,
                action=action,
                level=level,
                detail="testing stopped" if isinstance(refusal, TestingStopped) else str(refusal),
            )
            raise

    def record(self, grant: Grant, outcome: str, *, action: str, level: int, detail: str = ""):
        self._log(
            outcome,
            ip=grant.ip,
            port=grant.port,
            hostname=grant.hostname,
            action=action,
            level=level,
            detail=detail,
        )

    def connect(self, grant: Grant) -> socket.socket:
        """Open the TCP connection for a grant, to the address that was checked."""
        family = socket.AF_INET6 if ":" in grant.ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(settings.ACTIVE_TESTING_CONNECT_TIMEOUT)
        try:
            sock.connect((grant.ip, grant.port))
        except BaseException:
            sock.close()
            raise
        return sock
