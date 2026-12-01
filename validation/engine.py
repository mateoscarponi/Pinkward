"""Run graded tests on a verified scope, retest one finding, or run a controlled simulation."""

from __future__ import annotations

import ipaddress
import time

from django.conf import settings
from django.core.exceptions import ValidationError
from django.utils import timezone

from core.audit import record
from inventory.importers import Row, clean_text
from inventory.models import Asset, ImportBatch
from inventory.services import run_import
from knowledge.registry import get_knowledge_base
from remediation.models import Finding
from scopes.models import Scope

from . import nuclei, probes
from .egress import EgressDenied, EgressGuard, TestingStopped, WindowClosed, resolve
from .models import Level, Probe, TestingPolicy, TestRun

WEB_PORTS = (80, 443, 8080, 8443)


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
        known = Asset.objects.filter(organization=org).filter(
            kind__in=[Asset.Kind.SERVICE, Asset.Kind.IP]
        )
        for asset in known.order_by("ip", "identifier"):
            ip = asset.ip or asset.identifier
            if ip and scope.contains_ip(ip) and ip not in addresses:
                addresses.append(ip)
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


def _row(ip, port, *, hostname="", protocol="", banner="", product="") -> Row:
    return Row(
        ip=ip,
        port=port,
        hostname=hostname,
        protocol=protocol,
        banner=banner,
        product=product,
        observed_at=timezone.now(),
    )


def _execute(run: TestRun, guard: EgressGuard, sleep) -> list[Row]:
    level = run.level
    rows: list[Row] = []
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
            product, banner = "", result[1]
            if not protected:
                seen = step(probes.identify, guard, ip, port)
                if seen:
                    product = seen[0]
                    banner = clean_text(f"{seen[1]} {banner}", 256)
            rows.append(_row(ip, port, banner=banner, product=product))
            if level >= Level.NON_INTRUSIVE and not protected:
                match = get_knowledge_base().classify(port=port, transport="tcp")
                checks = probes.CHECKS_BY_FINGERPRINT.get(match.fingerprint.id, ()) if match else ()
                if port in WEB_PORTS:
                    checks = tuple(dict.fromkeys((*checks, *probes.WEB_CHECKS)))
                if level >= Level.SIMULATION and port in WEB_PORTS:
                    checks = (*checks, probes.check_admin_panels)
                for check in checks:
                    outcome = step(check, guard, ip, port)
                    if outcome and outcome.issue:
                        run.issues_found += 1
                        rows.append(_row(ip, port, protocol=outcome.protocol))

    if level >= Level.NON_INTRUSIVE:
        web_checks = probes.WEB_CHECKS
        if level >= Level.SIMULATION:
            web_checks = (*web_checks, probes.check_admin_panels)
        for hostname, ip in web:
            for check in web_checks:
                outcome = step(check, guard, ip, 443, hostname)
                if outcome and outcome.issue:
                    run.issues_found += 1
                    rows.append(_row(ip, 443, hostname=hostname, protocol=outcome.protocol))
    elif web:
        for hostname, ip in web:
            step(probes.http_request, guard, ip, 443, hostname=hostname)

    if level >= Level.NON_INTRUSIVE and web and nuclei.configured():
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
    return run


def start_run(scope: Scope, *, user, kind=TestRun.Kind.SCOPE, finding=None) -> TestRun:
    policy = policy_for(scope)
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


def execute_run(run: TestRun, *, sleep=time.sleep, resolver=resolve) -> TestRun:
    guard = EgressGuard(run, resolver=resolver)
    try:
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
    if rows:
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


# --- Retest -----------------------------------------------------------------------------------


def retest(finding: Finding, *, user, request=None, sleep=lambda _: None, resolver=resolve):
    asset = finding.asset
    if asset.kind != Asset.Kind.SERVICE or asset.scope is None:
        raise ValidationError("Only network services can be retested.")
    run = start_run(asset.scope, user=user, kind=TestRun.Kind.RETEST, finding=finding)
    guard = EgressGuard(run, resolver=resolver)
    protected = _asset_is_protected(asset)
    evidence = {"run": run.pk, "at": timezone.now().isoformat(), "level": run.level}
    try:
        state, _ = probes.tcp_connect(guard, asset.ip, asset.port, protected=protected)
        evidence["port"] = state
        still_there = state == Probe.Outcome.OPEN
        checks = probes.CHECKS_BY_FINGERPRINT.get(finding.fingerprint_id, ())
        if still_there and checks and run.level >= Level.NON_INTRUSIVE and not protected:
            results = [check(guard, asset.ip, asset.port, asset.hostname) for check in checks]
            still_there = any(r and r.issue for r in results)
            evidence["checks"] = [r.detail for r in results if r]
    except TestingStopped:
        _finish(run, TestRun.Status.STOPPED, "Stopped by the emergency stop.")
        raise ValidationError("Testing is stopped for this organization.") from None
    except EgressDenied as exc:
        _finish(run, TestRun.Status.REFUSED, str(exc))
        raise ValidationError(f"The retest was refused: {exc}.") from None

    now = timezone.now()
    finding.verification = evidence
    if still_there:
        if finding.status == Finding.Status.MITIGATED:
            finding.status = Finding.Status.OPEN
            finding.status_note = "A retest found the issue still present."
        finding.save(update_fields=["verification", "status", "status_note", "updated_at"])
        summary = "Still present."
    else:
        finding.status = Finding.Status.RESOLVED
        finding.resolved_at = now
        finding.verified_fixed_at = now
        finding.resolution = "Verified fixed by retest"
        finding.save(
            update_fields=[
                "verification",
                "status",
                "resolved_at",
                "verified_fixed_at",
                "resolution",
                "updated_at",
            ]
        )
        summary = "Verified fixed."
        from remediation.combinations import apply as apply_combinations

        apply_combinations(finding.organization)  # a broken chain stops raising the others
    record(
        "finding.retested",
        request=request,
        organization=finding.organization,
        target=finding,
        result=summary,
        run=run.pk,
    )
    _finish(run, TestRun.Status.COMPLETED, summary)
    return run, not still_there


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
