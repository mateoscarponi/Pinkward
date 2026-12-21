"""Problems another tool reported about something of yours (ADR 0026).

A finding opened here says "a tool reported it", never that the platform saw it: no test of ours
closes it and it never counts as verified. It closes when a newer file of the same tool says that
it is fine now, or no longer lists it in a file the owner calls complete.
"""

from __future__ import annotations

import hashlib

from cloud.models import CloudAccount
from knowledge.changes import REPORTED, key_for
from knowledge.registry import definition
from remediation import services as remediation
from remediation.models import Finding, PlanStep

from .models import Asset, ImportBatch, visible
from .scanners import ToolRow

NAMES = {
    ImportBatch.Source.NUCLEI: "nuclei",
    ImportBatch.Source.PROWLER: "Prowler",
    ImportBatch.Source.SCUBAGEAR: "ScubaGear",
    ImportBatch.Source.SCUBAGOGGLES: "ScubaGoggles",
}
SERIOUS = frozenset({"critical", "high"})


def finding_key(source: str, key: str) -> str:
    """One finding per tool and check on each asset. The key of a subject is a number."""
    digest = hashlib.sha256(f"{source}:{key}".encode()).hexdigest()
    return key_for(REPORTED, str(int(digest[:15], 16)))


def connected(organization) -> dict[str, CloudAccount]:
    """The cloud accounts whose results are accepted: the ones that passed their test, and the
    ones an administrator declared to be yours."""
    accounts = CloudAccount.objects.filter(organization=organization, enabled=True)
    return {
        f"{account.provider}:{account.account_id}": account
        for account in accounts.exclude(verified_at=None, access__in=("role", "keys"))
    }


def account_asset(organization, account: CloudAccount, source: str, when) -> Asset:
    return Asset.objects.get_or_create(
        organization=organization,
        kind=Asset.Kind.CLOUD_ACCOUNT,
        identifier=f"{account.provider}:{account.account_id}",
        defaults={
            "cloud_account": account,
            "discovered_via": account.provider,
            "first_seen": when,
            "last_seen": when,
            "last_source": source,
        },
    )[0]


def named_asset(organization, scope, name: str, source: str, when) -> Asset:
    """A name inside a verified domain, for what a tool says without an address and a port."""
    name = name.rstrip(".").lower()
    asset, _ = Asset.objects.get_or_create(
        organization=organization,
        kind=Asset.Kind.DOMAIN if name == scope.value else Asset.Kind.HOSTNAME,
        identifier=name,
        defaults={
            "discovered_via": source,
            "first_seen": when,
            "last_seen": when,
            "last_source": source,
        },
    )
    if asset.scope_id != scope.pk or asset.status != Asset.Status.CONFIRMED:
        asset.scope, asset.status = scope, Asset.Status.CONFIRMED
        asset.save(update_fields=["scope", "status"])
    return asset


def _close(finding: Finding, reason: str, when) -> None:
    """Closed on the word of the tool: ``verified_fixed_at`` stays empty."""
    finding.status = Finding.Status.RESOLVED
    finding.resolved_at = max(when, finding.first_seen)
    finding.resolution = reason
    finding.save(update_fields=["status", "resolved_at", "resolution", "updated_at"])


def _text(row: ToolRow, tool: str) -> str:
    severity = "does not say how serious it is"
    if row.severity in ("critical", "high", "medium", "low"):
        severity = f"calls it {row.severity}"
    where = f" at {row.where}" if row.where.startswith("/") else ""
    where = f", on {row.where}" if row.where and not where else where
    return f"{tool} reported “{row.title}”{where}, and {severity}. We did not check it ourselves."


def record(asset: Asset, row: ToolRow, batch: ImportBatch, when) -> tuple[Finding | None, str]:
    """Open, refresh or close the finding of one result. Returns it with what happened."""
    if asset.is_decoy:
        return None, ""
    key, tool = finding_key(batch.source, row.key), NAMES[batch.source]
    finding = Finding.objects.filter(asset=asset, fingerprint_id=key).first()
    if not row.present:
        if finding is None or not finding.is_active or when < finding.last_seen:
            return finding, ""
        _close(finding, f"A newer report of {tool} says that it is fine now.", when)
        return finding, "resolved"
    kind = definition(key)
    created = finding is None
    if created:
        finding = Finding(
            organization=asset.organization,
            asset=asset,
            fingerprint_id=key,
            first_seen=when,
            last_seen=when,
            opened_at=when,
        )
    elif when < finding.last_seen or (finding.resolved_at and when <= finding.resolved_at):
        return finding, ""  # an older file says nothing new
    outcome = "opened" if created else "updated"
    if finding.status == Finding.Status.RESOLVED:
        finding.mark_reopened(when)
        outcome = "reopened"
    elif finding.status == Finding.Status.MITIGATED and when > finding.last_seen:
        finding.status = Finding.Status.OPEN
        finding.status_note = f"Reported as fixed, but a newer report of {tool} still lists it."
    finding.last_seen = when
    finding.title = row.title[:200]
    fix = (
        f"{tool} advises: {row.advice}" if row.advice else f"Follow the advice in {tool}'s report."
    )
    finding.change = {
        "type": REPORTED,
        "tool": batch.source,
        "subject": row.title,
        "text": _text(row, tool),
        "source": f"{tool}, in a file uploaded here",
        "batch": batch.pk,
        "detected_at": when.isoformat(),
        "signals": {"tool_serious": row.severity in SERIOUS},
        "details": {"check": row.key, "severity": row.severity, "where": row.where},
    }
    remediation.assess(finding, asset, kind, reported_cves=list(row.cves))
    finding.save()
    if created:
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(kind.steps(name=asset.endpoint, fix=fix), start=1)
        )
    return finding, outcome


def close_unlisted(organization, source: str, seen: set[int], when) -> int:
    """After a file with everything the tool found: what it no longer lists is closed."""
    findings = Finding.objects.filter(
        visible("asset__"),
        organization=organization,
        status__in=Finding.ACTIVE_STATUSES,
        change__type=REPORTED,
        change__tool=source,
        last_seen__lte=when,
    ).exclude(pk__in=seen)
    for finding in findings:
        _close(finding, f"The newest complete report of {NAMES[source]} does not list it.", when)
    return len(findings)
