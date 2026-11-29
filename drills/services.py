"""Launch drills, confirm alerts and compute detection coverage by ATT&CK technique.

A network drill opens one connection to the exposed service through the egress guard, so it is
subject to the scope's signed level, window, rate, emergency stop and protected-equipment rules.
For services outside the protected packs it sends a single marker line containing the drill token,
so that the resulting alert can be matched. For protected equipment it only opens and closes the
connection, never sending bytes a controller might try to parse.

An event drill sends no traffic. It produces a firewall log line, in the fields the generated
Sigma rule reads, that the owner injects into its log pipeline to test the rule end to end.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import statistics
from datetime import timedelta

from django.core.exceptions import ValidationError
from django.utils import timezone

from core.audit import record
from detection.generator import coverage as detection_coverage
from detection.generator import sigma_rule
from inventory.models import Asset
from knowledge.registry import get_knowledge_base
from validation import engine
from validation.egress import EgressDenied, EgressGuard
from validation.models import Level, Probe, TestRun

from .models import Drill, DrillSettings

EXPIRY = timedelta(hours=24)
COVERAGE_WINDOW = timedelta(days=90)
TOKEN = re.compile(r"BREAKWATER-DRILL ([0-9a-f]{16})")


def drill_settings(organization) -> DrillSettings:
    obj, _ = DrillSettings.objects.get_or_create(organization=organization)
    return obj


def candidates(organization):
    """(asset, fingerprint, rule reference) for every service a generated rule covers."""
    items = []
    by_fingerprint = {item.fingerprint.id: item for item in detection_coverage(organization)}
    assets = Asset.objects.filter(
        organization=organization,
        kind=Asset.Kind.SERVICE,
        is_decoy=False,
        fingerprint_id__in=list(by_fingerprint),
        scope__verified_until__gt=timezone.now(),
    ).order_by("ip", "port")
    for asset in assets:
        item = by_fingerprint[asset.fingerprint_id]
        fp = item.fingerprint
        rule = (
            f"suricata:{fp.suricata[0].sid}" if fp.suricata else f"sigma:{sigma_rule(item)['id']}"
        )
        items.append((asset, fp, rule))
    return items


def marker(drill: Drill) -> bytes:
    return f"BREAKWATER-DRILL {drill.token}\r\n".encode("ascii")


def synthetic_event(drill: Drill) -> str:
    """A firewall log line in the fields the generated Sigma rule reads."""
    return json.dumps(
        {
            "timestamp": drill.launched_at.isoformat(),
            "action": "allow",
            "src_ip": "203.0.113.250",
            "dst_ip": drill.asset.ip,
            "dst_port": drill.asset.port,
            "transport": drill.asset.transport,
            "message": f"BREAKWATER-DRILL {drill.token} benign detection drill",
        },
        sort_keys=True,
    )


def launch(asset: Asset, *, mode: str, user, request=None) -> Drill:
    if asset.kind != Asset.Kind.SERVICE or not asset.fingerprint_id:
        raise ValidationError("Drills run against classified network services.")
    fp = get_knowledge_base().get(asset.fingerprint_id)
    if fp is None:
        raise ValidationError("Unknown service type.")
    match = [c for c in candidates(asset.organization) if c[0].pk == asset.pk]
    if not match:
        raise ValidationError("No generated detection rule covers this service yet.")
    if engine.policy_for(asset.scope).effective_level() < Level.SAFE_ACTIVE:
        raise ValidationError(
            "Drills need rules of engagement signed at level 1 or higher for this scope."
        )
    _, _, rule = match[0]
    drill = Drill(
        organization=asset.organization,
        asset=asset,
        fingerprint_id=fp.id,
        rule_ref=rule,
        techniques=list(fp.techniques),
        mode=mode,
        launched_by=user,
    )
    if mode == Drill.Mode.NETWORK:
        run = engine.start_run(asset.scope, user=user, kind=TestRun.Kind.SCOPE)
        drill.test_run = run
        guard = EgressGuard(run)
        protected = engine._asset_is_protected(asset)
        try:
            grant = guard.authorize(
                asset.ip, asset.port, level=Level.SAFE_ACTIVE, action="drill", protected=protected
            )
            sock = guard.connect(grant)
            try:
                if not protected:
                    sock.sendall(marker(drill))
            finally:
                sock.close()
            guard.record(
                grant,
                Probe.Outcome.OPEN,
                action="drill",
                level=Level.SAFE_ACTIVE,
                detail=f"drill {drill.token}",
            )
            engine._finish(run, TestRun.Status.COMPLETED, f"Detection drill {drill.token}.")
        except (EgressDenied, OSError) as exc:
            engine._finish(run, TestRun.Status.REFUSED, str(exc))
            drill.status = Drill.Status.FAILED
            drill.note = str(exc)[:255]
    drill.save()
    record(
        "drill.launched",
        request=request,
        organization=asset.organization,
        target=drill,
        mode=mode,
        status=drill.status,
    )
    return drill


def confirm(
    drill: Drill, *, detected: bool, source: str, user=None, request=None, at=None
) -> Drill:
    if drill.status not in (Drill.Status.LAUNCHED, Drill.Status.MISSED):
        return drill
    when = at or timezone.now()
    if detected and (drill.status == Drill.Status.MISSED or when - drill.launched_at > EXPIRY):
        # Drills not confirmed within 24 hours count as missed, whichever channel reports them.
        # A late alert is kept in the audit trail but never turns a miss into a detection.
        if drill.status == Drill.Status.LAUNCHED:
            drill.status = Drill.Status.MISSED
            drill.save(update_fields=["status"])
        record(
            "drill.late_alert",
            request=request,
            actor=user,
            organization=drill.organization,
            target=drill,
            source=source,
            hours_after_launch=round((when - drill.launched_at).total_seconds() / 3600, 1),
        )
        return drill
    if detected:
        drill.status = Drill.Status.DETECTED
        drill.detected_at = when
        drill.detection_source = source
    else:
        drill.status = Drill.Status.MISSED
    drill.save(update_fields=["status", "detected_at", "detection_source"])
    record(
        "drill.confirmed",
        request=request,
        actor=user,
        organization=drill.organization,
        target=drill,
        detected=detected,
        source=source,
    )
    return drill


def expire(organization=None, *, now=None) -> int:
    """Mark drills still waiting after the deadline as missed; every organization if none given."""
    now = now or timezone.now()
    overdue = Drill.objects.filter(status=Drill.Status.LAUNCHED, launched_at__lt=now - EXPIRY)
    if organization is not None:
        overdue = overdue.filter(organization=organization)
    return overdue.update(status=Drill.Status.MISSED)


def verify_signature(secret: str, body: bytes, header: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header or "")


def tokens_in(body: bytes) -> list[str]:
    text = body[:65536].decode("utf-8", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict) and isinstance(data.get("token"), str):
        return [data["token"]]
    return list(dict.fromkeys(TOKEN.findall(text)))


def coverage_by_technique(organization, *, now=None) -> list[dict]:
    """For each ATT&CK technique of the services present: covered, missed or untested."""
    now = now or timezone.now()
    techniques: dict[str, dict] = {}
    for _, fp, _ in candidates(organization):
        for technique in fp.techniques:
            entry = techniques.setdefault(technique, {"technique": technique, "services": set()})
            entry["services"].add(fp.name)
    recent = Drill.objects.filter(organization=organization, launched_at__gte=now - COVERAGE_WINDOW)
    for entry in techniques.values():
        drills = [d for d in recent if entry["technique"] in d.techniques]
        detected = [d for d in drills if d.status == Drill.Status.DETECTED]
        missed = [d for d in drills if d.status == Drill.Status.MISSED]
        entry["status"] = "covered" if detected else "missed" if missed else "untested"
        entry["services"] = sorted(entry["services"])
        times = [d.seconds_to_detect for d in detected if d.seconds_to_detect is not None]
        entry["median_seconds"] = int(statistics.median(times)) if times else None
    return sorted(techniques.values(), key=lambda e: e["technique"])


def summary(organization) -> dict:
    rows = coverage_by_technique(organization)
    times = [
        d.seconds_to_detect
        for d in Drill.objects.filter(organization=organization, status=Drill.Status.DETECTED)
        if d.seconds_to_detect is not None
    ]
    covered = sum(r["status"] == "covered" for r in rows)
    return {
        "techniques": len(rows),
        "covered": covered,
        "coverage_percent": round(100 * covered / len(rows)) if rows else None,
        "median_seconds_to_detect": int(statistics.median(times)) if times else None,
    }
