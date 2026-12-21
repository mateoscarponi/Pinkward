"""Open, refresh and close the findings that surface changes cause.

* An important change on a name inside a verified scope opens a finding, prioritised by the same
  model as every other finding (ADR 0003) from the inputs of its type (``knowledge/changes.yaml``).
* Names outside the verified scopes stay candidates, as everywhere else: no finding.
* A finding whose cause is gone closes by itself: the host disappeared, the certificate was
  renewed, the check passes again. A check that passes again counts as *verified fixed*.
* Changes the owner must confirm (a new host, new name or mail servers) close at the next photo
  after the owner reported them as fixed, unless the same kind of change happened again.
* A closed finding whose cause comes back is reopened, as for imported data.
"""

from __future__ import annotations

from django.utils import timezone

from inventory.models import Asset
from knowledge.changes import PREFIX, key_for
from knowledge.registry import definition
from remediation import services as remediation
from remediation.models import Finding, PlanStep

from .compare import CERTIFICATE_WARNING_DAYS, Change, certificate_days

CONFIRMED_BY_OWNER = (
    "Confirmed by the owner, and the next photo of the surface saw no further change."
)
# Change findings the owner confirms, by the source of the photo that confirms them.
CONFIRMED_AT = {
    key_for("new-host"): "discovery",
    key_for("name-servers-changed"): "discovery",
    key_for("mail-servers-changed"): "discovery",
    key_for("certificate-new-issuer"): "discovery",
}


def asset_for(organization, identifier: str) -> Asset | None:
    """The confirmed domain or host-name asset a change is about, if it is in a verified scope."""
    asset = (
        Asset.objects.filter(
            organization=organization,
            kind__in=[Asset.Kind.DOMAIN, Asset.Kind.HOSTNAME],
            identifier=identifier,
        )
        .select_related("scope", "organization")
        .order_by("kind")
        .first()
    )
    if asset is None or asset.status != Asset.Status.CONFIRMED or asset.is_decoy:
        return None
    if asset.scope is None or not asset.scope.is_active:
        return None
    return asset


def _evidence(change: Change, when, snapshot_id) -> dict:
    return {**change.as_dict(), "detected_at": when.isoformat(), "snapshot": snapshot_id}


def open_for(organization, change: Change, *, when, snapshot_id=None) -> str | None:
    """Open, refresh or reopen the finding for an important change. Returns what happened."""
    if not change.key or not change.in_scope:
        return None
    asset = asset_for(organization, change.subject)
    kind = definition(change.key)
    if asset is None or kind is None:
        return None
    finding, created = Finding.objects.get_or_create(
        asset=asset,
        fingerprint_id=change.key,
        defaults={
            "organization": organization,
            "title": kind.name,
            "first_seen": when,
            "last_seen": when,
            "opened_at": when,
        },
    )
    outcome = "opened" if created else "updated"
    if change.kind == "issuer_added" and finding.status in Finding.ACTIVE_STATUSES:
        # Certificates of an earlier photo that nobody confirmed yet stay in the finding.
        change.after = list(dict.fromkeys([*(finding.change.get("after") or []), *change.after]))
    if not created and finding.status == Finding.Status.RESOLVED:
        finding.mark_reopened(when)
        outcome = "reopened"
    elif not created and finding.status == Finding.Status.MITIGATED:
        # Reported as fixed, but the same kind of change happened again.
        finding.status = Finding.Status.OPEN
        finding.status_note = "Seen again after it was reported as fixed."
        outcome = "reopened"
    finding.last_seen = max(finding.last_seen, when)
    finding.change = _evidence(change, when, snapshot_id)
    remediation.assess(finding, asset, kind, reported_cves=[])
    finding.save()
    if created:
        values = {
            "name": change.subject,
            "before": ", ".join(change.before) if isinstance(change.before, list) else "",
            "after": ", ".join(change.after) if isinstance(change.after, list) else "",
            "date": change.date,
            "fix": change.fix or "Run the posture checks to see what to fix.",
        }
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(kind.steps(**values), start=1)
        )
    return outcome


def _gone(data: dict, identifier: str) -> bool:
    """True when a domain observed in this photo would list ``identifier`` but does not."""
    observed = [
        seed for seed in data["domains"] if identifier == seed or identifier.endswith("." + seed)
    ]
    return bool(observed) and not any(
        identifier in section["names"] for section in data["domains"].values()
    )


def _settled(data: dict, identifier: str, check_id: str) -> str | None:
    host = ((data.get("posture") or {}).get("hosts") or {}).get(identifier)
    if host is None:
        return None
    return (host["checks"].get(check_id) or {}).get("settled")


def _close(finding: Finding, reason: str, when, *, verified: bool = False) -> None:
    finding.status = Finding.Status.RESOLVED
    finding.resolved_at = max(when, finding.first_seen)
    finding.resolution = reason
    fields = ["status", "resolved_at", "resolution", "updated_at"]
    if verified:
        finding.verified_fixed_at = finding.resolved_at
        finding.verification = {
            "source": "monitoring",
            "at": when.isoformat(),
            "check": finding.change.get("check", ""),
        }
        fields += ["verified_fixed_at", "verification"]
    finding.save(update_fields=fields)


def _reason_to_close(finding: Finding, data: dict, source: str, when) -> tuple[str, bool] | None:
    """Why this change finding can close now, and whether that proves a fix; or None."""
    key = finding.fingerprint_id
    identifier = finding.asset.identifier
    if key == key_for("new-host") and source == "discovery" and _gone(data, identifier):
        return "No longer found by discovery.", False
    if key == key_for("certificate-expiring") and source == "posture":
        days = certificate_days(data, identifier, now=when)
        if days is not None and days > CERTIFICATE_WARNING_DAYS:
            return "The certificate was renewed.", True
        return None
    if key.startswith(key_for("check-regressed") + ":") and source == "posture":
        status = _settled(data, identifier, finding.change.get("check", ""))
        if status == "pass":
            return "The check passes again.", True
        if status in ("warn", "fail") and finding.status == Finding.Status.MITIGATED:
            finding.status = Finding.Status.OPEN
            finding.status_note = "Reported as fixed, but the posture checks still fail."
            finding.save(update_fields=["status", "status_note", "updated_at"])
        return None
    if finding.status == Finding.Status.MITIGATED and CONFIRMED_AT.get(key) == source:
        return CONFIRMED_BY_OWNER, False
    return None


def sync(
    organization, data: dict, changes: list[Change], *, source: str, when=None, snapshot_id=None
) -> dict:
    """Bring the change findings of ``organization`` in line with a new photo."""
    when = when or timezone.now()
    counts = {"opened": 0, "reopened": 0, "updated": 0, "resolved": 0}
    seen = set()
    for change in changes:
        outcome = open_for(organization, change, when=when, snapshot_id=snapshot_id)
        if outcome:
            counts[outcome] += 1
            seen.add((change.subject, change.key))
    active = Finding.objects.filter(
        organization=organization,
        fingerprint_id__startswith=PREFIX,
        status__in=Finding.ACTIVE_STATUSES,
    ).select_related("asset")
    for finding in active:
        if (finding.asset.identifier, finding.fingerprint_id) in seen:
            continue
        reason = _reason_to_close(finding, data, source, when)
        if reason:
            _close(finding, reason[0], when, verified=reason[1])
            counts["resolved"] += 1
    return counts
