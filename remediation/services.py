"""Findings lifecycle: creation from observations, assessment, owner actions, resolution."""

from __future__ import annotations

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from core.audit import record
from knowledge.registry import definition, get_knowledge_base
from vulns.models import EpssScore, KevEntry

from . import combinations, prioritization, sla
from .lifecycle import end_acceptances
from .models import Finding, PlanStep

DECOY_NOTE = "Marked as a decoy by the owner."
# The one order of findings, everywhere: priority, then the highest EPSS probability, then the
# score, then the oldest, then the database id, so two findings never swap places between pages.
ORDERING = ("-priority_rank", F("epss_max").desc(nulls_last=True), "-score", "first_seen", "pk")


def ranked(queryset):
    return queryset.order_by(*ORDERING)


def position(finding, queryset) -> tuple[int, int] | None:
    """Where an open finding stands among ``queryset`` (open findings): (place, total)."""
    ids = list(ranked(queryset).values_list("pk", flat=True))
    if finding.pk not in ids:
        return None
    return ids.index(finding.pk) + 1, len(ids)


AUTOMATABLE_REASON = {
    True: "Abuse can be automated (for example no authentication or default credentials).",
    False: "Abuse needs manual work or valid credentials.",
}


def _candidate_cves(asset, fingerprint, reported: list[str]) -> list[str]:
    haystack = f"{asset.vendor} {asset.product}".lower()
    cves = [cve.id for cve in fingerprint.cves if any(v in haystack for v in cve.vendors)]
    return cves + [cve for cve in reported if cve not in cves]


def assess(
    finding: Finding,
    asset,
    fingerprint,
    reported_cves: list[str] | None = None,
    *,
    targets: dict | None = None,
) -> None:
    """(Re)compute the priority, CVE context and deadline of *finding* in place."""
    if reported_cves is None:
        reported_cves = [c["id"] for c in finding.cves if c.get("reported")]
    cve_ids = _candidate_cves(asset, fingerprint, list(reported_cves))
    kev = {entry.cve_id: entry for entry in KevEntry.objects.filter(cve_id__in=cve_ids)}
    epss = {score.cve_id: score for score in EpssScore.objects.filter(cve_id__in=cve_ids)}

    exploitation, exploitation_reason = prioritization.exploitation_for(
        baseline=fingerprint.exploitation, kev_cves=set(kev)
    )
    impact, impact_reason = prioritization.human_impact_for(
        baseline=fingerprint.human_impact,
        category=fingerprint.category,
        life_safety_sector=asset.organization.is_life_safety_sector,
        criticality=asset.criticality,
    )
    controlled = bool(asset.exposure_control.strip())
    decision = prioritization.decide(
        exploitation=exploitation,
        exposure="controlled" if controlled else "open",
        automatable=fingerprint.automatable,
        human_impact=impact,
        reasons=(
            exploitation_reason,
            "Restricted by a recorded compensating control."
            if controlled
            else "Reachable from the internet.",
            AUTOMATABLE_REASON[fingerprint.automatable],
            impact_reason,
        ),
    )
    finding.priority = decision.priority
    finding.priority_rank = decision.rank
    finding.score = decision.score
    finding.decision = decision.as_dict()
    finding.cves = [
        {
            "id": cve,
            "kev": cve in kev,
            "kev_due": kev[cve].due_date.isoformat() if cve in kev and kev[cve].due_date else "",
            "epss": epss[cve].epss if cve in epss else None,
            "reported": cve in reported_cves,
        }
        for cve in cve_ids
    ]
    finding.epss_max = max((score.epss for score in epss.values()), default=None)
    # What KEV and EPSS add, for the breakdown on the finding's page.
    finding.decision["kev"] = {
        "cves": sorted(kev),
        "points": prioritization.EXPLOITATION_POINTS["active"]
        - prioritization.EXPLOITATION_POINTS[fingerprint.exploitation]
        if kev
        else 0,
    }
    top = max(epss.values(), key=lambda score: (score.epss, score.cve_id), default=None)
    finding.decision["epss"] = (
        {"cve": top.cve_id, "probability": top.epss, "percentile": top.percentile} if top else None
    )
    sla.refresh(finding, targets)  # a new priority moves the deadline


def record_observation(asset, observation) -> str | None:
    """Create or refresh the finding for an observed asset. Returns what happened."""
    if asset.is_decoy or not asset.fingerprint_id:
        return None
    fingerprint = get_knowledge_base().get(asset.fingerprint_id)
    if fingerprint is None:
        return None
    finding, created = Finding.objects.get_or_create(
        asset=asset,
        fingerprint_id=fingerprint.id,
        defaults={
            "organization": asset.organization,
            "title": fingerprint.name,
            "first_seen": observation.observed_at,
            "last_seen": observation.observed_at,
            "opened_at": observation.observed_at,
        },
    )
    outcome = "opened" if created else "updated"
    if not created and finding.status == Finding.Status.RESOLVED:
        finding.status = Finding.Status.OPEN
        finding.resolved_at = None
        finding.resolution = ""
        finding.reopened_count += 1
        finding.opened_at = observation.observed_at  # a fresh deadline from now on
        finding.overdue_since = None
        outcome = "reopened"
    finding.last_seen = max(finding.last_seen, observation.observed_at)
    assess(finding, asset, fingerprint, reported_cves=list(observation.cves))
    finding.save()
    if created:
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(fingerprint.remediation, start=1)
        )
    return outcome


def resolve_unseen(organization, scopes, seen_asset_ids, *, source: str, as_of) -> int:
    """Resolve active findings whose service is absent from a complete snapshot of *source*."""
    candidates = (
        Finding.objects.filter(
            organization=organization,
            status__in=Finding.ACTIVE_STATUSES,
            asset__scope__in=scopes,
            asset__last_source=source,
            asset__is_decoy=False,
        )
        .exclude(asset_id__in=seen_asset_ids)
        .select_related("asset")
    )
    resolved = 0
    for finding in candidates:
        finding.status = Finding.Status.RESOLVED
        finding.resolved_at = max(as_of, finding.first_seen)
        finding.resolution = "No longer seen in a complete snapshot from the same source."
        finding.save(update_fields=["status", "resolved_at", "resolution", "updated_at"])
        resolved += 1
    return resolved


def reprioritize(queryset=None) -> int:
    """Assess findings again (after a KEV or EPSS sync, or a change of context), then re-apply
    the combination rules in every organization concerned."""
    targets: dict[int, dict] = {}
    findings = (
        queryset
        if queryset is not None
        else Finding.objects.filter(status__in=Finding.ACTIVE_STATUSES)
    )
    updated = 0
    for finding in findings.select_related("asset__organization"):
        # A fingerprint, or the type of the surface change that opened the finding (ADR 0007).
        fingerprint = definition(finding.fingerprint_id)
        if fingerprint is None:
            continue
        organization = finding.asset.organization
        if organization.pk not in targets:
            targets[organization.pk] = sla.targets_for(organization)
        assess(finding, finding.asset, fingerprint, targets=targets[organization.pk])
        finding.save()
        updated += 1
    from orgs.models import Organization

    for organization in Organization.objects.filter(pk__in=targets):
        combinations.apply(organization)
    return updated


# --- Owner actions ---------------------------------------------------------------------------


def set_step(step: PlanStep, *, done: bool, user, request=None) -> None:
    step.done = done
    step.done_by = user if done else None
    step.done_at = timezone.now() if done else None
    step.save(update_fields=["done", "done_by", "done_at"])
    record(
        "finding.step_updated",
        request=request,
        organization=step.finding.organization,
        target=step.finding,
        step=step.order,
        done=done,
    )


def report_fixed(finding: Finding, *, user, note: str = "", request=None) -> None:
    if finding.status not in Finding.ACTIVE_STATUSES:
        raise ValidationError("Only open findings can be reported as fixed.")
    finding.status = Finding.Status.MITIGATED
    finding.status_note = note.strip()[:2000]
    finding.save(update_fields=["status", "status_note", "updated_at"])
    record(
        "finding.fix_reported", request=request, organization=finding.organization, target=finding
    )


# Accepting a risk takes two people: see remediation.lifecycle.


def reopen(finding: Finding, *, user, request=None) -> None:
    was = finding.status
    finding.status = Finding.Status.OPEN
    finding.resolved_at = None
    finding.resolution = ""
    if was != Finding.Status.MITIGATED:
        finding.opened_at = timezone.now()  # a fresh deadline from now on
        finding.overdue_since = None
    sla.refresh(finding)
    finding.save()
    if was == Finding.Status.ACCEPTED:
        end_acceptances(finding, note="Reopened by an administrator before the acceptance ended.")
    combinations.apply(finding.organization)
    record(
        "finding.reopened",
        request=request,
        organization=finding.organization,
        target=finding,
        previous_status=was,
    )


@transaction.atomic
def update_asset_context(
    asset, *, criticality: str, exposure_control: str, is_decoy: bool, user, request=None
) -> None:
    asset.criticality = criticality
    asset.exposure_control = exposure_control.strip()[:2000]
    became_decoy = is_decoy and not asset.is_decoy
    stopped_being_decoy = asset.is_decoy and not is_decoy
    asset.is_decoy = is_decoy
    asset.save(update_fields=["criticality", "exposure_control", "is_decoy"])
    if stopped_being_decoy:
        asset.findings.filter(status=Finding.Status.ACCEPTED, status_note=DECOY_NOTE).update(
            status=Finding.Status.OPEN, status_note="", opened_at=timezone.now(), overdue_since=None
        )
    active = asset.findings.filter(status__in=Finding.ACTIVE_STATUSES)
    if became_decoy:
        active.update(status=Finding.Status.ACCEPTED, status_note=DECOY_NOTE)
    else:
        reprioritize(active)
    record(
        "asset.context_updated",
        request=request,
        organization=asset.organization,
        target=asset,
        criticality=criticality,
        controlled=bool(asset.exposure_control),
        decoy=is_decoy,
    )
