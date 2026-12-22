"""Run graded tests on a verified scope, retest one finding, or run a controlled simulation."""

from __future__ import annotations

import ipaddress
import time
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone

from core.audit import record
from inventory.importers import Row, clean_text
from inventory.models import Asset, ImportBatch, Observation
from inventory.services import run_import
from knowledge import signs
from knowledge.changes import how_it_closes
from knowledge.registry import get_knowledge_base
from remediation import intrusion, sla
from remediation.models import Finding
from scopes.models import Scope

from . import connections, nuclei, probes
from .egress import (
    BROKEN_RULES,
    PROTECTED_REFUSAL,
    EgressDenied,
    EgressGuard,
    TestingStopped,
    WindowClosed,
    resolve,
)
from .models import Level, Probe, TestingControl, TestingPolicy, TestRun

WEB_PORTS = (80, 443, 8080, 8443)
# Addresses per check of a whole network in the training scenario: its recorded answers come back
# at once, but every probe still goes through the guard and the probe log.
TRAINING_SWEEP_ADDRESSES = 6
SWEEP_EVERY = timedelta(days=7)


def policy_for(scope: Scope) -> TestingPolicy:
    policy, _ = TestingPolicy.objects.get_or_create(scope=scope)
    return policy


def port_plan() -> dict[int, bool]:
    """TCP ports from the knowledge base, each marked protected when only protected packs use it."""
    plan: dict[int, list[bool]] = {}
    for fp in get_knowledge_base().all():
        if "tcp" in fp.transports:
            for port in fp.ports:
                plan.setdefault(port, []).append(fp.protected)
    return {port: all(flags) for port, flags in sorted(plan.items())}


def _asset_is_protected(asset: Asset | None) -> bool:
    if asset is None:
        return False
    if asset.criticality == Asset.Criticality.SAFETY:
        return True
    fp = get_knowledge_base().get(asset.fingerprint_id) if asset.fingerprint_id else None
    return bool(fp and fp.protected)


def targets(scope: Scope) -> tuple[list[str], list[tuple[str, str]]]:
    """Addresses to port-test and (host name, address) pairs for HTTP checks."""
    org = scope.organization
    limit = settings.ACTIVE_TESTING_MAX_TARGETS
    addresses: list[str] = []
    web: list[tuple[str, str]] = []
    if scope.kind == Scope.Kind.CIDR:
        # Addresses only an outside view knows are left to the check of the whole network, so a
        # test never closes the "Not in your inventory" finding it would confirm (ADR 0011).
        addresses = sorted(known_addresses(scope), key=lambda ip: ipaddress.ip_address(ip))
    else:
        names = Asset.objects.filter(
            organization=org,
            status=Asset.Status.CONFIRMED,
            kind__in=[Asset.Kind.DOMAIN, Asset.Kind.HOSTNAME],
        ).order_by("identifier")
        for asset in names:
            if scope.contains_hostname(asset.identifier):
                for ip in resolve(asset.identifier)[:2]:
                    web.append((asset.identifier, ip))
    return addresses[:limit], web[:limit]


def known_addresses(scope: Scope) -> set[str]:
    """Addresses of a verified network that the organization's own records name: its inventory,
    reports, tests and discovery. A service only the check of the whole network has seen does
    not make its address known (ADR 0011)."""
    from inventory.outside import DISCOVERY_SOURCES

    org = scope.organization
    known = {
        asset.identifier
        for asset in Asset.objects.filter(organization=org, kind=Asset.Kind.IP)
        if scope.contains_ip(asset.identifier)
    }
    services = Asset.objects.filter(organization=org, kind=Asset.Kind.SERVICE, ip__isnull=False)
    observations = Observation.objects.filter(asset__in=services)
    outside = set(
        observations.filter(source__in=DISCOVERY_SOURCES).values_list("asset_id", flat=True)
    )
    inside = set(
        observations.exclude(source__in=DISCOVERY_SOURCES).values_list("asset_id", flat=True)
    )
    for asset in services:
        if asset.pk in outside - inside:
            continue
        if scope.contains_ip(str(asset.ip)):
            known.add(str(asset.ip))
    return known


def sweep_size(organization) -> int:
    if organization.is_training:
        return TRAINING_SWEEP_ADDRESSES
    return settings.ACTIVE_TESTING_SWEEP_ADDRESSES


def sweep_targets(scope: Scope, policy: TestingPolicy, limit: int) -> tuple[list[str], dict]:
    """The next addresses of the network that nobody listed, from where the last check stopped."""
    network = scope.network()
    if scope.kind != Scope.Kind.CIDR or network is None or network.version != 4:
        return [], {}
    hosts = list(network.hosts()) or [network.network_address]
    known = known_addresses(scope)
    total = len(hosts)
    index = policy.sweep_next if policy.sweep_next < total else 0
    chosen: list[str] = []
    while index < total and len(chosen) < limit:
        address = str(hosts[index])
        index += 1
        if address not in known:
            chosen.append(address)
    return chosen, {
        "first": chosen[0] if chosen else "",
        "last": chosen[-1] if chosen else "",
        "addresses": len(chosen),
        "position": index,
        "total": total,
        "known": len(known),
        "complete": index >= total,
    }


def sweep_status(scope: Scope, policy: TestingPolicy) -> dict | None:
    """Where the check of a whole network stands, for the rules page. None for what it cannot
    walk (domains, IPv6 networks)."""
    network = scope.network()
    if scope.kind != Scope.Kind.CIDR or network is None or network.version != 4:
        return None
    total = network.num_addresses - 2 if network.prefixlen < 31 else network.num_addresses
    last = TestRun.objects.filter(scope=scope, kind=TestRun.Kind.SWEEP).order_by("-started_at")
    return {
        "total": total,
        "position": policy.sweep_next if policy.sweep_next < total else 0,
        "size": sweep_size(scope.organization),
        "ports": len(port_plan()),
        "known": len(known_addresses(scope)),
        "last": last.first(),
    }


def _row(ip, port, **facts) -> Row:
    return Row(ip=ip, port=port, observed_at=timezone.now(), **facts)


def _seen_row(ip, port, seen, banner, *, hostname="") -> Row:
    """The row of an open service: what it calls itself, or the product it was recognised as."""
    if seen is None:
        return _row(ip, port, hostname=hostname, banner=banner)
    banner = clean_text(f"{seen.banner} {banner}", 256)
    if seen.sign is None:
        return _row(ip, port, hostname=hostname, banner=banner, product=seen.product)
    return _product_row(ip, port, seen.sign, seen.version, banner, hostname=hostname)


def _product_row(ip, port, sign, version, banner, *, hostname="") -> Row:
    return _row(
        ip,
        port,
        hostname=hostname,
        protocol=sign.problem,
        vendor=sign.product.maker,
        product=sign.product.name,
        version=version,
        banner=banner,
    )


def _ask_products(step, guard, ip, port, seen, *, hostname="") -> Row | None:
    """Level 2: the version of the product that answered, and whether it asks for a login."""
    known = [seen.sign] if seen and seen.sign else signs.on_port(port)
    for sign in known:
        answer = step(probes.ask_product, guard, ip, port, sign, hostname)
        if answer and answer.confirmed:
            version = answer.version or (seen.version if seen else "")
            return _product_row(ip, port, sign, version, answer.open, hostname=hostname)
    return None


def _issues(run, step, checks, guard, ip, port, hostname="") -> list[Row]:
    """Run the checks; one row per kind of problem, saying everything that was found."""
    found: dict[str, list[str]] = {}
    for check in checks:
        outcome = step(check, guard, ip, port, hostname)
        if outcome and outcome.issue:
            run.issues_found += 1
            found.setdefault(outcome.protocol, []).append(outcome.detail)
    return [
        _row(ip, port, hostname=hostname, protocol=problem, banner=clean_text(" ".join(said), 256))
        for problem, said in found.items()
    ]


def _execute(run: TestRun, guard: EgressGuard, sleep) -> list[Row]:
    level = run.level
    rows: list[Row] = []
    if run.kind == TestRun.Kind.RECHECK:
        # One service, named by the finding: nothing else is touched.
        asset = run.finding.asset
        by_name = run.scope.kind == Scope.Kind.DOMAIN
        addresses, plan = ([], {}) if by_name else ([asset.ip], {asset.port: False})
        web = [(asset.hostname, asset.ip)] if by_name and asset.port == 443 else []
    else:
        addresses, web = targets(run.scope)
        plan = port_plan()
    assets = {
        (a.ip, a.port): a
        for a in Asset.objects.filter(organization=run.organization, kind=Asset.Kind.SERVICE)
    }
    rate = min(guard_rate(run), settings.ACTIVE_TESTING_MAX_PROBES_PER_MINUTE)
    pause = 60.0 / rate

    def step(callable_, *args, **kwargs):
        try:
            return callable_(*args, **kwargs)
        except (TestingStopped, WindowClosed):
            raise
        except EgressDenied:
            return None
        finally:
            sleep(pause)

    for ip in addresses:
        for port, protected_port in plan.items():
            protected = protected_port or _asset_is_protected(assets.get((ip, port)))
            result = step(probes.tcp_connect, guard, ip, port, protected=protected)
            if not result or result[0] != Probe.Outcome.OPEN:
                continue
            run.open_services += 1
            seen = None if protected else step(probes.identify, guard, ip, port)
            rows.append(_seen_row(ip, port, seen, result[1]))
            if level >= Level.NON_INTRUSIVE and not protected:
                product = _ask_products(step, guard, ip, port, seen)
                if product:
                    rows.append(product)
                match = get_knowledge_base().classify(port=port, transport="tcp")
                checks = probes.CHECKS_BY_FINGERPRINT.get(match.fingerprint.id, ()) if match else ()
                if port in WEB_PORTS:
                    checks = tuple(dict.fromkeys((*checks, *probes.WEB_CHECKS)))
                checks = (*checks, *probes.PORT_CHECKS.get(port, ()))
                if level >= Level.SIMULATION and port in WEB_PORTS:
                    checks = (*checks, probes.check_admin_panels)
                rows += _issues(run, step, checks, guard, ip, port)

    if level >= Level.NON_INTRUSIVE:
        web_checks = (*probes.WEB_CHECKS, *probes.PORT_CHECKS[443])
        if level >= Level.SIMULATION:
            web_checks = (*web_checks, probes.check_admin_panels)
        for hostname, ip in web:
            seen = step(probes.identify, guard, ip, 443, hostname)
            if seen and seen.sign:
                rows.append(_seen_row(ip, 443, seen, "", hostname=hostname))
                product = _ask_products(step, guard, ip, 443, seen, hostname=hostname)
                if product:
                    rows.append(product)
            rows += _issues(run, step, web_checks, guard, ip, 443, hostname)
    elif web:
        for hostname, ip in web:
            seen = step(probes.identify, guard, ip, 443, hostname)
            if seen and seen.sign:
                rows.append(_seen_row(ip, 443, seen, "", hostname=hostname))

    if (
        level >= Level.NON_INTRUSIVE
        and web
        and run.kind != TestRun.Kind.RECHECK
        and nuclei.configured()
    ):
        authorized = []
        for hostname, ip in web:
            grant = step(
                guard.authorize,
                ip,
                443,
                level=Level.NON_INTRUSIVE,
                action="http-engine",
                hostname=hostname,
            )
            if grant:
                authorized.append(f"https://{hostname}")
        try:
            for item in nuclei.run(sorted(set(authorized)), rate_per_minute=rate):
                run.issues_found += 1
                Probe.objects.create(
                    run=run,
                    hostname=item["matched_at"][:253],
                    port=443,
                    action="http-engine",
                    level=Level.NON_INTRUSIVE,
                    outcome=Probe.Outcome.ISSUE,
                    detail=f"{item['severity']}: {item['name']}"[:255],
                )
        except nuclei.EngineUnavailable as exc:
            run.summary = str(exc)
    return rows


def _sweep(run: TestRun, guard: EgressGuard, sleep, prober) -> list[Row]:
    """Level 1 on the next addresses of a verified network: connect to the knowledge-base ports,
    read the banner, and identify web services with one request. Nothing else.

    The cursor moves past an address only when all of its ports were asked about. A refusal other
    than a protected port (the rate limit, a scope that changed) ends the run there, and the next
    run starts again at that address."""
    policy = policy_for(run.scope)
    addresses, info = sweep_targets(run.scope, policy, sweep_size(run.organization))
    run.sweep = info  # the same dict: the run page shows the plan even if the window closes
    plan = port_plan()
    rate = min(guard_rate(run), settings.ACTIVE_TESTING_MAX_PROBES_PER_MINUTE)
    pause = 60.0 / rate
    rows: list[Row] = []
    refused = ""

    def step(callable_, *args, **kwargs):
        nonlocal refused
        try:
            return callable_(*args, **kwargs)
        except (TestingStopped, WindowClosed):
            raise
        except EgressDenied as exc:
            if str(exc) != PROTECTED_REFUSAL:  # a protected port is expected: go past it
                refused = str(exc)
            return None
        finally:
            sleep(pause)

    checked = 0
    for ip in addresses:
        found = []
        for port, protected in plan.items():
            result = step(prober.tcp_connect, guard, ip, port, protected=protected)
            if refused:
                break
            if not result or result[0] != Probe.Outcome.OPEN:
                continue
            seen = None if protected else step(prober.identify, guard, ip, port)
            if refused:
                break
            found.append(_seen_row(ip, port, seen, result[1]))
        if refused:
            break
        rows.extend(found)
        checked += 1
    if refused and checked < len(addresses):
        network = run.scope.network()
        first = int((list(network.hosts()) or [network.network_address])[0])
        info.update(
            addresses=checked,
            last=addresses[checked - 1] if checked else "",
            position=int(ipaddress.ip_address(addresses[checked])) - first,
            complete=False,
            refused=refused,
            stopped_at=addresses[checked],
        )
    run.open_services += len(rows)
    TestingPolicy.objects.filter(pk=policy.pk).update(
        sweep_next=0 if info.get("complete") else info.get("position", 0)
    )
    return rows


def prober_for(organization):
    """The training scenario answers from recordings, still through the guard and the probe log."""
    if organization.is_training:
        from .training import RecordedProber

        return RecordedProber()
    return probes


def window_text(policy) -> str:
    if policy.window_start is None or policy.window_end is None:
        return "The rules allow tests at any time."
    return (
        f"The rules allow tests from {policy.window_start:%H:%M} to {policy.window_end:%H:%M} UTC."
    )


def guard_rate(run: TestRun) -> int:
    return policy_for(run.scope).max_probes_per_minute


def _finish(run: TestRun, status: str, summary: str) -> TestRun:
    run.status = status
    run.summary = summary[:2000]
    run.finished_at = timezone.now()
    run.save()
    connections.seal(run)
    return run


def start_run(scope: Scope, *, user, kind=TestRun.Kind.SCOPE, finding=None) -> TestRun:
    policy = policy_for(scope)
    if policy.is_broken:
        raise ValidationError(
            f"No test can run: {BROKEN_RULES}. An administrator must read them and sign again."
        )
    level = policy.effective_level()
    if level < Level.SAFE_ACTIVE:
        raise ValidationError(
            "Active tests need signed rules of engagement at level 1 or higher for this scope."
        )
    return TestRun.objects.create(
        organization=scope.organization,
        scope=scope,
        kind=kind,
        finding=finding,
        level=level,
        requested_by=user,
    )


def start_sweep(scope: Scope, *, user=None) -> TestRun:
    network = scope.network()
    if scope.kind != Scope.Kind.CIDR or network is None or network.version != 4:
        raise ValidationError("Only verified IPv4 networks can be checked address by address.")
    run = start_run(scope, user=user, kind=TestRun.Kind.SWEEP)
    run.level = Level.SAFE_ACTIVE  # level 1 only, whatever the rules allow
    run.save(update_fields=["level"])
    return run


def due_sweeps(now=None) -> list[Scope]:
    """Verified IPv4 networks whose check of the whole network is due, with the window open."""
    now = now or timezone.now()
    stopped = set(
        TestingControl.objects.filter(stopped=True).values_list("organization_id", flat=True)
    )
    due = []
    policies = TestingPolicy.objects.filter(
        level__gte=Level.SAFE_ACTIVE,
        signed_at__isnull=False,
        scope__kind=Scope.Kind.CIDR,
        scope__organization__is_training=False,
    ).select_related("scope", "scope__organization")
    for policy in policies:
        scope = policy.scope
        network = scope.network()
        if (
            not scope.is_active
            or network is None
            or network.version != 4
            or scope.organization_id in stopped
            or policy.effective_level() < Level.SAFE_ACTIVE
            or not policy.in_window(now)
        ):
            continue
        runs = TestRun.objects.filter(scope=scope)
        if runs.filter(
            status=TestRun.Status.RUNNING, started_at__gte=now - timedelta(hours=2)
        ).exists():
            continue
        last = runs.filter(kind=TestRun.Kind.SWEEP).order_by("-started_at").first()
        continuing = policy.sweep_next > 0 and (
            last is None or last.started_at <= now - timedelta(minutes=55)
        )
        if last is None or last.started_at <= now - SWEEP_EVERY or continuing:
            due.append(scope)
    return due


def execute_run(
    run: TestRun, *, sleep=time.sleep, resolver=resolve, prober=None, now=None
) -> TestRun:
    guard = EgressGuard(run, resolver=resolver, now=now)
    try:
        if run.kind == TestRun.Kind.SWEEP:
            rows = _sweep(run, guard, sleep, prober or prober_for(run.organization))
        else:
            rows = _execute(run, guard, sleep)
    except TestingStopped:
        return _finish(run, TestRun.Status.STOPPED, "Stopped by the emergency stop.")
    except WindowClosed:
        return _finish(
            run,
            TestRun.Status.REFUSED,
            "The testing window closed; nothing more was sent. "
            + window_text(policy_for(run.scope)),
        )
    if run.kind == TestRun.Kind.SWEEP:
        summary = _sweep_summary(run, rows)
    elif rows:
        batch = run_import(
            run.organization, rows, source=ImportBatch.Source.ACTIVE, filename=f"test run {run.pk}"
        )
        summary = f"{batch.rows_accepted} observations, {batch.findings_opened} new findings."
    elif run.probes_denied and not run.probes_sent:
        summary = "Nothing was sent: the guard refused every connection. See the probe log."
    else:
        summary = "No open services found on the tested ports."
    record(
        "testing.run_finished",
        organization=run.organization,
        target=run,
        probes=run.probes_sent,
        denied=run.probes_denied,
        level=run.level,
    )
    return _finish(run, TestRun.Status.COMPLETED, summary)


def _sweep_summary(run: TestRun, rows: list[Row]) -> str:
    info = run.sweep or {}
    stopped = ""
    if info.get("refused"):
        stopped = (
            f" The guard refused {info['stopped_at']} ({info['refused']}); the next check starts"
            " again there."
        )
        if not info.get("addresses"):
            return f"Nothing was checked.{stopped} See the probe log."
    elif not info.get("addresses"):
        return "Every address of this network is already in your records: nothing to check."
    where = f"Checked {info['addresses']} addresses, {info['first']} to {info['last']}"
    if not rows:
        return f"{where}: nothing open on the tested ports.{stopped}"
    from inventory.outside import mark_not_in_inventory

    batch = run_import(
        run.organization,
        rows,
        source=ImportBatch.Source.SWEEP,
        filename=f"network check {run.pk}",
    )
    unlisted = mark_not_in_inventory(run.organization, batch, when=timezone.now())
    return f"{where}: {batch.rows_accepted} open services, {unlisted} that nobody listed.{stopped}"


# --- Retest -----------------------------------------------------------------------------------


class RetestResult(models.TextChoices):
    """What a retest can conclude. Only FIXED closes a finding, and only on an answer: silence
    proves nothing, because a broken link between us and the service looks the same.

    An answer that the service is gone is not enough either. From outside, a service that was
    removed, one stopped for maintenance and one too busy to accept connections all look alike.
    So a port that refuses, or stays silent while the address answers elsewhere, verifies a fix
    only when somebody reported that fix first: the test confirms what a person said was done,
    it does not guess it (``_look_again``)."""

    FIXED = "fixed", "Verified fixed"
    # Gone from outside, and not called fixed: a person still has to look for an intrusion.
    HELD = "held", "Closed from outside, not verified yet"
    PRESENT = "present", "Still present"
    INCONCLUSIVE = "inconclusive", "No conclusion"


RETEST_TRIES = 2  # one lost packet must not decide anything
# Practice data: the label and the record say that no connection was opened.
RECORDED_RESOLUTION = (
    "Verified fixed in practice: the scenario's recorded answer, no connection was opened"
)
MAX_WITNESSES = 3


# Why a retest that saw the service gone still gave no conclusion (``evidence["why"]``).
NO_FIX_REPORTED = "no-fix-reported"


def _answers(guard, ip: str, port: int) -> str:
    """How ``port`` answers one connection: open, closed, or "" for silence or a refusal by the
    guard."""
    try:
        state, _ = probes.tcp_connect(guard, ip, port)
    except TestingStopped:
        raise
    except EgressDenied:
        return ""
    return state if state in (Probe.Outcome.OPEN, Probe.Outcome.CLOSED) else ""


def _witness(guard, asset: Asset) -> tuple[int, str] | None:
    """Another service of the same address that answers now: its port and how it answered.

    When a port stays silent, this tells a firewall that drops the traffic (the usual fix) from an
    address we cannot reach at all. Only services already in the inventory are asked, with the
    same single connection, through the same guard.

    It says that the address can be reached. It does not say that the same machine answered: one
    address can stand in front of several machines.
    """
    others = Asset.objects.filter(
        organization=asset.organization,
        kind=Asset.Kind.SERVICE,
        ip=asset.ip,
        port__isnull=False,
        transport="tcp",
        is_decoy=False,
    ).exclude(port=asset.port)
    ports = {}
    for other in others.order_by("-last_seen"):
        if not _asset_is_protected(other):
            ports.setdefault(other.port, other)
    for port in list(ports)[:MAX_WITNESSES]:
        if state := _answers(guard, asset.ip, port):
            return port, state
    return None


def _silent_between_two_answers(guard, asset: Asset, protected: bool) -> tuple[str, str]:
    """The port has just stayed silent. Returns its state now, and the witness in words ("" when
    there is none).

    A witness asked once, after the silence, could be answering just as an outage ends. So the
    order is: the port is silent, the witness answers, the port is asked again, and the same
    witness answers again. Only a silence with the address reachable before and after it counts.
    """
    witness = _witness(guard, asset)
    if witness is None:
        return Probe.Outcome.FILTERED, ""
    port, first = witness
    state, _ = probes.tcp_connect(guard, asset.ip, asset.port, protected=protected)
    if state != Probe.Outcome.FILTERED:
        return state, ""
    if not _answers(guard, asset.ip, port):
        return state, ""
    return state, f"port {port} of the same address answered before and after ({first})"


def _recorded_answer(guard, asset: Asset, protected: bool) -> str:
    """Training data: its documentation addresses never answer, so the scenario's own answer (the
    port was closed) stands in, still through the guard and the probe log."""
    grant = guard.authorize(
        asset.ip, asset.port, level=Level.SAFE_ACTIVE, action="tcp", protected=protected
    )
    guard.record(
        grant,
        Probe.Outcome.CLOSED,
        action="tcp",
        level=Level.SAFE_ACTIVE,
        detail="recorded training answer",
    )
    return Probe.Outcome.CLOSED


def _look_again(guard, finding: Finding, evidence: dict) -> RetestResult:
    asset, protected = finding.asset, _asset_is_protected(finding.asset)
    if finding.organization.is_training:
        evidence["port"] = _recorded_answer(guard, asset, protected)
        evidence["recorded"] = True
        return RetestResult.FIXED
    for _ in range(RETEST_TRIES):
        state, _banner = probes.tcp_connect(guard, asset.ip, asset.port, protected=protected)
        if state != Probe.Outcome.FILTERED:
            break
    if state == Probe.Outcome.FILTERED:
        state, evidence["witness"] = _silent_between_two_answers(guard, asset, protected)
    evidence["port"] = state
    if state == Probe.Outcome.FILTERED and not evidence["witness"]:
        return RetestResult.INCONCLUSIVE
    if state in (Probe.Outcome.CLOSED, Probe.Outcome.FILTERED):
        # The service is gone from outside. That is what a fix looks like, and also a service
        # stopped for maintenance or too busy to accept: only a reported fix is confirmed.
        if finding.status not in (Finding.Status.MITIGATED, Finding.Status.RESOLVED):
            evidence["why"] = NO_FIX_REPORTED
            return RetestResult.INCONCLUSIVE
        return RetestResult.FIXED

    checks = probes.CHECKS_BY_FINGERPRINT.get(finding.fingerprint_id, ())
    if not checks or guard.run.level < Level.NON_INTRUSIVE or protected:
        return RetestResult.PRESENT
    results = [check(guard, asset.ip, asset.port, asset.hostname) for check in checks]
    evidence["checks"] = [r.detail for r in results if r]
    if any(r and r.issue for r in results):
        return RetestResult.PRESENT
    if not all(results):  # a check got no usable answer: it cannot vouch for the fix
        return RetestResult.INCONCLUSIVE
    return RetestResult.FIXED


def retest(
    finding: Finding, *, user, request=None, sleep=lambda _: None, resolver=resolve, now=None
):
    """Look at one finding again. Returns the run and a ``RetestResult``."""
    if closes := how_it_closes(finding.fingerprint_id):
        # A vendor's access, a touched tripwire or what another tool looked at is not something to
        # probe: a closed port or a silent one says nothing of it (ADR 0018, 0026, 0031).
        raise ValidationError(f"No retest can check this problem: it closes when {closes}.")
    asset = finding.asset
    if asset.kind != Asset.Kind.SERVICE or asset.scope is None:
        raise ValidationError("Only network services can be retested.")
    if asset.transport != "tcp":
        # Our tests speak TCP. A closed TCP port says nothing about the same number in UDP.
        raise ValidationError(
            "This service uses UDP, which our tests cannot see. Check it with whoever changed it, "
            "then mark it as fixed: it will say that a person confirmed it, not a test."
        )
    run = start_run(asset.scope, user=user, kind=TestRun.Kind.RETEST, finding=finding)
    guard = EgressGuard(run, resolver=resolver, now=now)
    evidence = {"run": run.pk, "at": timezone.now().isoformat(), "level": run.level}
    try:
        result = _look_again(guard, finding, evidence)
    except TestingStopped:
        _finish(run, TestRun.Status.STOPPED, "Stopped by the emergency stop.")
        raise ValidationError("Testing is stopped for this organization.") from None
    except EgressDenied as exc:
        _finish(run, TestRun.Status.REFUSED, str(exc))
        raise ValidationError(f"The retest was refused: {exc}.") from None

    now = timezone.now()
    evidence["result"] = result.value
    if result is RetestResult.FIXED:
        if finding.status != Finding.Status.RESOLVED and intrusion.holds(finding):
            # Gone from outside; a person still has to look. The answer says so too: the
            # message, the page and the activity record must not call this "Verified fixed".
            finding.verification = {**evidence, "held": True}
            result = RetestResult.HELD
        elif finding.status == Finding.Status.RESOLVED and finding.verified_fixed_at:
            # Proven before: the date of the fix stays, and this is one more proof of it.
            finding.verification = {**finding.verification, "checked_again": evidence["at"]}
        else:
            finding.verification = evidence
            finding.resolved_at = finding.verified_fixed_at = now
            finding.resolution = (
                RECORDED_RESOLUTION if evidence.get("recorded") else "Verified fixed by retest"
            )
            finding.status = Finding.Status.RESOLVED
    elif result is RetestResult.PRESENT:
        finding.verification = evidence
        if finding.status == Finding.Status.RESOLVED:
            finding.mark_reopened(now)
            sla.refresh(finding)
            finding.status_note = "A retest found the issue again."
        elif finding.status == Finding.Status.MITIGATED:
            finding.status = Finding.Status.OPEN
            finding.status_note = "A retest found the issue still present."
    elif finding.status != Finding.Status.RESOLVED:
        finding.verification = evidence  # an earlier proof is never replaced by silence
    finding.save()
    if result is not RetestResult.INCONCLUSIVE:
        from remediation.combinations import apply as apply_combinations

        apply_combinations(finding.organization)  # a broken chain stops raising the others
    summary = f"{result.label}."
    record(
        "finding.retested",
        request=request,
        organization=finding.organization,
        target=finding,
        result=summary,
        run=run.pk,
        problem=finding.fingerprint_id,
        **({"recorded": True} if evidence.get("recorded") else {}),
    )
    _finish(run, TestRun.Status.COMPLETED, summary)
    return run, result


# --- Level 3 simulation -----------------------------------------------------------------------


def simulate(
    scope: Scope,
    *,
    user,
    target: str,
    port: int,
    path: str,
    username: str,
    password: str,
    request=None,
    resolver=resolve,
):
    """One login attempt with an owner-supplied credential. The credential is never stored."""
    run = start_run(scope, user=user)
    if run.level < Level.SIMULATION:
        _finish(run, TestRun.Status.REFUSED, "Level 3 is not approved for this scope.")
        raise ValidationError("Level 3 needs signed rules and approval by a second administrator.")
    try:
        ipaddress.ip_address(target)
        hostname, ips = "", [target]
    except ValueError:
        hostname, ips = target, resolver(target)[:1]
    if not ips:
        _finish(run, TestRun.Status.REFUSED, "The host name does not resolve.")
        raise ValidationError("The host name does not resolve.")
    guard = EgressGuard(run, resolver=resolver)
    try:
        outcome = probes.simulate_login(
            guard, ips[0], port, hostname=hostname, path=path, username=username, password=password
        )
    except (EgressDenied, OSError) as exc:
        _finish(run, TestRun.Status.REFUSED, f"Refused or unreachable: {exc}")
        raise ValidationError(f"The simulation did not run: {exc}") from None
    if outcome.issue:
        run.issues_found = 1
        run_import(
            scope.organization,
            [_row(ips[0], port, hostname=hostname, protocol=outcome.protocol)],
            source=ImportBatch.Source.ACTIVE,
            filename=f"simulation {run.pk}",
        )
    record(
        "testing.simulation",
        request=request,
        organization=scope.organization,
        target=run,
        issue=outcome.issue,
        username_length=len(username),
    )
    _finish(run, TestRun.Status.COMPLETED, outcome.detail)
    return run, outcome
