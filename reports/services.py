"""Posture score, its history, the executive report and the framework views.

Score (0 to 100), averaged over the parts that have data:

* **exposure** (weight 50): 100 minus 25 per open Immediate finding, 10 per Urgent, 3 per
  Planned and 1 per Monitor, never below 0;
* **posture checks** (weight 30): the share of posture checks passed (a warning counts half);
* **detection** (weight 20): the share of ATT&CK techniques with a detected drill.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from drills import services as drills
from inventory.models import visible
from knowledge.registry import definition
from metrics.compute import organization_summary
from posture import services as posture
from posture.models import CheckResult
from remediation.models import Finding
from validation.models import TestingPolicy

from . import compliance, frameworks
from .models import ScoreSnapshot

PENALTY = {"immediate": 25, "urgent": 10, "planned": 3, "monitor": 1}
WEIGHTS = {"exposure": 50, "posture": 30, "detection": 20}


def _visible_findings(organization):
    from remediation.views import visible_findings

    return visible_findings(organization)


def score(organization) -> dict:
    open_findings = _visible_findings(organization).filter(status__in=Finding.ACTIVE_STATUSES)
    counts = dict.fromkeys(PENALTY, 0)
    for priority in open_findings.values_list("priority", flat=True):
        counts[priority] = counts.get(priority, 0) + 1
    exposure = max(0, 100 - sum(PENALTY[k] * v for k, v in counts.items()))
    parts = {
        "exposure": exposure,
        "posture": posture.score(organization),
        "detection": drills.summary(organization)["coverage_percent"],
    }
    available = {k: v for k, v in parts.items() if v is not None}
    total_weight = sum(WEIGHTS[k] for k in available)
    overall = round(sum(WEIGHTS[k] * v for k, v in available.items()) / total_weight)
    return {"score": overall, "parts": parts, "open_findings": counts}


def record_snapshot(organization, *, day=None) -> ScoreSnapshot:
    current = score(organization)
    snapshot, _ = ScoreSnapshot.objects.update_or_create(
        organization=organization,
        day=day or timezone.localdate(),
        defaults={
            "score": current["score"],
            "exposure_score": current["parts"]["exposure"],
            "posture_score": current["parts"]["posture"],
            "detection_score": current["parts"]["detection"],
            "open_findings": current["open_findings"],
        },
    )
    return snapshot


def history(organization, *, days: int = 180) -> list[ScoreSnapshot]:
    since = timezone.localdate() - timedelta(days=days)
    return list(ScoreSnapshot.objects.filter(organization=organization, day__gte=since))


def sparkline(points: list[int], *, width: int = 320, height: int = 64) -> str:
    """SVG polyline coordinates for scores from 0 to 100."""
    if not points:
        return ""
    if len(points) == 1:
        points = points * 2
    step = width / (len(points) - 1)
    return " ".join(
        f"{round(i * step, 1)},{round(height - (value / 100) * height, 1)}"
        for i, value in enumerate(points)
    )


def _iso(value) -> str:
    return value.isoformat() if value else ""


def evidence(organization) -> dict:
    """Every piece of evidence for and against each CSF 2.0 subcategory and CIS v8 control, and
    each mapped control of the other frameworks (ADR 0016).

    Each item says what it is (a finding, a verified fix, a posture check, a drill, the signed
    rules of engagement, the inventory), so an auditor can follow it back to the platform. A
    finding whose risk was accepted counts on neither side: it is listed apart, as ``accepted``.
    """
    csf: dict[str, dict] = {
        code: {
            "code": code,
            "text": text,
            "function": frameworks.function_of(code),
            "gaps": [],
            "met": [],
            "accepted": [],
        }
        for code, text in frameworks.CSF_SUBCATEGORIES.items()
    }
    cis: dict[int, dict] = {
        number: {"number": number, "title": title, "gaps": [], "met": [], "accepted": []}
        for number, title in frameworks.CIS_CONTROLS.items()
    }
    other = compliance.empty()

    def add(codes, controls, item: dict, *, side: str, keys=()):
        for code in codes:
            csf[code][side].append(item)
        for number in controls:
            cis[number][side].append(item)
        compliance.add(other, keys, item, side=side)

    for finding in _visible_findings(organization).order_by("pk"):
        fingerprint = definition(finding.fingerprint_id)
        codes, controls = frameworks.finding_mapping(finding, fingerprint)
        item = {
            "type": "finding",
            "id": finding.pk,
            "title": finding.title,
            "asset": finding.asset.endpoint,
            "priority": finding.priority,
            "status": finding.status,
            "first_seen": _iso(finding.first_seen),
            "due_at": _iso(finding.due_at),
            "resolved_at": _iso(finding.resolved_at),
        }
        if finding.status in Finding.ACTIVE_STATUSES:
            side = "gaps"
        elif finding.status == Finding.Status.ACCEPTED:
            side = "accepted"
        else:
            side = "met"
        add(codes, controls, item, side=side, keys=compliance.finding_keys(finding, fingerprint))
        if finding.verified_fixed_at:
            fix = {
                "type": "verified_fix",
                "finding": finding.pk,
                "title": finding.title,
                "at": _iso(finding.verified_fixed_at),
                "by": finding.verification.get("source", "retest"),
            }
            add(["RS.MI-02"], [], fix, side="met", keys=["verified-fix"])
    for result in CheckResult.objects.filter(organization=organization).select_related("asset"):
        codes, controls = frameworks.POSTURE_MAP.get(result.check_id, ([], []))
        item = {
            "type": "posture_check",
            "asset": result.asset.identifier,
            "check": result.check_id,
            "status": result.status,
            "summary": result.summary,
            "checked_at": _iso(result.checked_at),
        }
        keys = compliance.check_keys(result.check_id)
        if result.status in (CheckResult.Status.FAIL, CheckResult.Status.WARN):
            add(codes, controls, item, side="gaps", keys=keys)
        elif result.status == CheckResult.Status.PASS:
            add(codes, controls, item, side="met", keys=keys)
    for row in drills.coverage_by_technique(organization):
        item = {"type": "detection_drill", **{k: _plain(v) for k, v in row.items()}}
        if row["status"] == "covered":
            add(["DE.CM-01"], [8, 13], item, side="met", keys=["drill"])
        elif row["status"] == "missed":
            add(["DE.CM-01"], [8, 13], item, side="gaps", keys=["drill"])
    policies = TestingPolicy.objects.filter(
        scope__organization=organization, signed_at__isnull=False
    )
    signed = [p for p in policies.select_related("scope").order_by("scope__value") if p.is_sealed]
    if signed:
        item = {
            "type": "rules_of_engagement",
            "signed": [
                {"scope": p.scope.value, "level": p.level, "signed_at": _iso(p.signed_at)}
                for p in signed
            ],
        }
        add(["GV.RR-02"], [18], item, side="met", keys=["rules-of-engagement"])
    assets = organization.assets.filter(visible()).count()
    if assets:
        item = {"type": "asset_inventory", "assets": assets}
        add(["ID.AM-01"], [1], item, side="met", keys=["inventory"])
    for side, item, codes, keys in vendor_evidence(organization):
        add(codes, [15], item, side=side, keys=keys)
    return {"csf": csf, "cis": cis, "compliance": other}


def vendor_evidence(organization, on=None):
    """What the vendor access register (ADR 0018) proves: each active access within its dates and
    reviewed on time, and each vendor's latest report, certificate or agreement. Only what people
    recorded about a file, never the file. A lapsed access is not listed here: its open finding
    already counts against the same controls."""
    from vendors.models import VendorAccess, VendorEvidence

    on = on or timezone.localdate()
    accesses = VendorAccess.objects.filter(
        organization=organization, status=VendorAccess.Status.ACTIVE
    ).select_related("vendor")
    for access in accesses.order_by("vendor__name", "pk"):
        if access.state(on) in ("expired", "overdue"):
            continue
        item = {
            "type": "vendor_access",
            "id": access.pk,
            "vendor": access.vendor.name,
            "method": access.method,
            "ends_on": access.ends_on.isoformat(),
            "last_reviewed_on": access.last_reviewed_on.isoformat(),
            "next_review_on": access.next_review_on.isoformat(),
        }
        yield "met", item, ["GV.SC-04", "GV.SC-07"], ["vendor-register"]
    files = (
        VendorEvidence.objects.filter(organization=organization)
        .select_related("vendor")
        .defer("content")
        .order_by("vendor__name", "-uploaded_at", "-pk")
    )
    latest: dict[tuple[int, bool], VendorEvidence] = {}
    for evidence in files:
        if evidence.kind == VendorEvidence.Kind.OTHER:
            continue
        group = (evidence.vendor_id, evidence.kind in VendorEvidence.ASSURANCE)
        known = latest.get(group)
        # A vendor's newest current file speaks for it; an old one only when none is current.
        if known is None or (evidence.is_current(on) and not known.is_current(on)):
            latest[group] = evidence
    for (_, assurance), evidence in sorted(
        latest.items(), key=lambda pair: (pair[1].vendor.name, not pair[0][1])
    ):
        item = {
            "type": "vendor_evidence",
            "id": evidence.pk,
            "vendor": evidence.vendor.name,
            "kind": evidence.kind,
            "title": evidence.title,
            "covers_until": evidence.covers_until.isoformat() if evidence.covers_until else None,
            "uploaded_at": _iso(evidence.uploaded_at),
            "sha256": evidence.sha256,
        }
        side = "met" if evidence.is_current(on) else "gaps"
        if assurance:
            yield side, item, ["GV.SC-07"], ["vendor-assurance"]
        else:
            yield side, item, ["GV.SC-05"], ["vendor-agreement"]


def _plain(value):
    return value.isoformat() if hasattr(value, "isoformat") else value


def framework_view(organization, found: dict | None = None) -> dict:
    """How many pieces of evidence count for and against each CSF 2.0 subcategory and CIS
    control: the counts of ``evidence``."""
    found = found or evidence(organization)
    rows_by_code = {code: _counted(row) for code, row in found["csf"].items()}
    functions = []
    for prefix, name in frameworks.CSF_FUNCTIONS.items():
        rows = [row for code, row in rows_by_code.items() if code.startswith(prefix + ".")]
        functions.append(
            {
                "name": name,
                "rows": rows,
                "gaps": sum(r["gaps"] for r in rows),
                "met": sum(r["met"] for r in rows),
            }
        )
    cis = [_counted(row) for row in found["cis"].values()]
    return {"functions": functions, "cis": cis}


def _counted(row: dict) -> dict:
    return {**row, **{side: len(row[side]) for side in compliance.SIDES}}


def executive_report(organization) -> dict:
    current = score(organization)
    record_snapshot(organization)
    past = history(organization)
    from remediation.services import ranked

    top = list(
        ranked(
            _visible_findings(organization)
            .filter(status__in=Finding.ACTIVE_STATUSES)
            .select_related("asset")
        )[:5]
    )
    for finding in top:
        finding.frameworks = frameworks.for_finding(finding)
    found = evidence(organization)
    return {
        "generated_at": timezone.now(),
        "score": current,
        "history": past,
        "sparkline": sparkline([s.score for s in past]),
        "first_score": past[0].score if past else current["score"],
        "metrics": organization_summary(organization),
        "top_findings": top,
        "recent": list(reversed(past[-8:])),
        "frameworks": framework_view(organization, found),
        "compliance": compliance.view(found["compliance"]),
        "drills": drills.summary(organization),
    }


def findings_export(organization) -> list[dict]:
    rows = []
    for finding in _visible_findings(organization).select_related("asset").order_by("pk"):
        fingerprint = definition(finding.fingerprint_id)
        codes, controls = frameworks.finding_mapping(finding, fingerprint)
        rows.append(
            {
                "id": finding.pk,
                "title": finding.title,
                "asset": finding.asset.endpoint,
                "service": finding.fingerprint_id,
                "priority": finding.priority,
                "status": finding.status,
                "first_seen": finding.first_seen.isoformat(),
                "resolved_at": finding.resolved_at.isoformat() if finding.resolved_at else "",
                "verified_fixed_at": finding.verified_fixed_at.isoformat()
                if finding.verified_fixed_at
                else "",
                "cves": ";".join(c.get("id", "") for c in finding.cves),
                "nist_csf": ";".join(codes),
                "cis_controls": ";".join(str(c) for c in controls),
                **compliance.codes(compliance.finding_keys(finding, fingerprint)),
            }
        )
    return rows


def checks_export(organization) -> list[dict]:
    rows = []
    for result in CheckResult.objects.filter(organization=organization).select_related("asset"):
        codes, controls = frameworks.POSTURE_MAP.get(result.check_id, ([], []))
        rows.append(
            {
                "asset": result.asset.identifier,
                "check": result.check_id,
                "status": result.status,
                "summary": result.summary,
                "checked_at": result.checked_at.isoformat(),
                "nist_csf": ";".join(codes),
                "cis_controls": ";".join(str(c) for c in controls),
                **compliance.codes(compliance.check_keys(result.check_id)),
            }
        )
    return rows
