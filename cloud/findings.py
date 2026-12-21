"""Inventory assets and findings from a cloud check (ADR 0014, section 5).

Buckets become cloud storage assets, public addresses IP address assets, internet-facing load
balancers and public databases host name assets. Each is tied to the account that reports it: the
account's own API confirms it, so it is shown like an asset inside a verified scope while the
account stays connected. It has no verified scope, so nothing tests, checks or looks it up.

Three change types open findings, prioritised by the model of ADR 0003. A finding closes, as
verified fixed, only when a later check read the same service and region completely and no
longer sees the problem.
"""

from __future__ import annotations

from django.utils import timezone

from inventory.models import Asset
from knowledge.changes import key_for
from knowledge.registry import definition
from remediation import services as remediation
from remediation.models import Finding, PlanStep

from .analysis import (
    AI_KEYS,
    DATABASE,
    FIREWALL,
    STORAGE,
    TYPES,
    WORDS,
    Exposure,
    reportable,
)
from .models import CloudAccount
from .providers.base import Snapshot

KEYS = {key_for(kind): kind for kind in TYPES}


def source_label(account) -> str:
    label = f"{WORDS[account.provider]['account']} {account.account_id}"
    return f"{label} ({account.label})" if account.label else label


def _asset(account, kind: str, identifier: str, when, facts: dict, ip: str | None = None):
    asset, created = Asset.objects.get_or_create(
        organization=account.organization,
        kind=kind,
        identifier=identifier,
        defaults={
            "status": Asset.Status.CONFIRMED,
            "cloud_account": account,
            "discovered_via": account.provider,
            "first_seen": when,
            "last_seen": when,
            "last_source": account.provider,
            "ip": ip,
            "details": {"cloud": facts},
        },
    )
    if not created:
        # Found before by discovery, for example as the alias target of one of your names: the
        # account confirms it now.
        asset.details = {**(asset.details or {}), "cloud": facts}
        asset.cloud_account = account
        asset.status = Asset.Status.CONFIRMED
        asset.last_seen = max(asset.last_seen, when)
        asset.last_source = account.provider
        if ip and not asset.ip:
            asset.ip = ip
        asset.save(
            update_fields=["details", "cloud_account", "status", "last_seen", "last_source", "ip"]
        )
    return asset


def inventory(account, check, snapshot: Snapshot, when) -> dict[tuple[str, str], Asset]:
    """Add or refresh the inventory assets of everything the check found exposed or public."""
    base = {"provider": account.provider, "account": account.account_id, "account_pk": account.pk}
    assets: dict[tuple[str, str], Asset] = {}

    def put(kind, identifier, facts, ip=None):
        facts = {**base, "check": check.pk, **facts}
        assets[(kind, identifier)] = _asset(account, kind, identifier, when, facts, ip)

    for storage in snapshot.storage:
        put(
            Asset.Kind.CLOUD_STORAGE,
            snapshot.storage_id(storage),
            {
                "type": "bucket",
                "region": storage.region,
                "public": storage.public,
                "write": storage.write,
                "reasons": list(storage.reasons),
                "blocked": list(storage.blocked),
                "guardrails": list(storage.guardrails),
                "complete": storage.complete,
            },
        )
    elastic = {address.ip: address for address in snapshot.addresses}
    for machine in snapshot.machines:
        for address in machine.addresses:
            if reportable(address):
                put(
                    Asset.Kind.IP,
                    address,
                    {
                        "type": "instance",
                        "region": machine.region,
                        "instance": machine.id,
                        "name": machine.name,
                        "state": machine.state,
                        "groups": list(machine.groups),
                        "elastic": address in elastic,
                    },
                    ip=address,
                )
    for address in snapshot.addresses:
        if reportable(address.ip) and (Asset.Kind.IP, address.ip) not in assets:
            put(
                Asset.Kind.IP,
                address.ip,
                {
                    "type": "elastic-ip",
                    "region": address.region,
                    "attached_to": address.attached_to,
                    "elastic": True,
                },
                ip=address.ip,
            )
    for balancer in snapshot.balancers:
        if balancer.dns_name:
            put(
                Asset.Kind.HOSTNAME,
                balancer.dns_name.lower(),
                {
                    "type": "load-balancer",
                    "region": balancer.region,
                    "name": balancer.name,
                    "kind": balancer.kind,
                    "ports": list(balancer.ports),
                },
            )
    for database in snapshot.databases:
        if database.public and database.host:
            put(
                Asset.Kind.HOSTNAME,
                database.host.lower(),
                {
                    "type": "database",
                    "region": database.region,
                    "database": database.id,
                    "engine": database.engine,
                    "port": database.port,
                },
            )
    if snapshot.ai_identities:
        put(
            Asset.Kind.CLOUD_ACCOUNT,
            f"{account.provider}:{account.account_id}",
            {"type": "account", "label": account.label},
        )
    return assets


def _open(account, check, exposure: Exposure, asset: Asset, when) -> str | None:
    kind = definition(key_for(exposure.type))
    if kind is None or asset.is_decoy:
        return None
    finding, created = Finding.objects.get_or_create(
        asset=asset,
        fingerprint_id=kind.key,
        defaults={
            "organization": account.organization,
            "title": kind.name,
            "first_seen": when,
            "last_seen": when,
            "opened_at": when,
        },
    )
    outcome = "opened" if created else "updated"
    if not created and finding.status == Finding.Status.RESOLVED:
        finding.mark_reopened(when)
        outcome = "reopened"
    elif finding.status == Finding.Status.MITIGATED:
        finding.status = Finding.Status.OPEN
        finding.status_note = "Reported as fixed, but the cloud check still sees it."
    finding.title = f"{kind.name}: {exposure.subject}"[:200]
    finding.last_seen = max(finding.last_seen, when)
    finding.change = {
        "type": exposure.type,
        "subject": exposure.subject,
        "text": exposure.text,
        "fix": exposure.fix,
        "source": source_label(account),
        "cloud_account": account.pk,
        "check": check.pk,
        "region": exposure.region,
        "service": exposure.service,
        "detected_at": when.isoformat(),
        "signals": exposure.signals,
        "details": exposure.details,
    }
    remediation.assess(finding, asset, kind, reported_cves=[])
    finding.save()
    if created:
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(
                kind.steps(name=exposure.subject, fix=exposure.fix), start=1
            )
        )
    return outcome


def _reason_to_close(finding: Finding, snapshot: Snapshot) -> str | None:
    """Why a finding that this check did not see again can close, or None to keep it open."""
    change = finding.change or {}
    kind = KEYS.get(finding.fingerprint_id)
    region = change.get("region", "")
    identifier = finding.asset.identifier
    if kind == STORAGE:
        if not snapshot.read("s3", ""):
            return None
        storage = {snapshot.storage_id(s): s for s in snapshot.storage}.get(identifier)
        if storage is None:
            return "The bucket is no longer in the account."
        return "The bucket is no longer open to the internet." if storage.complete else None
    if kind == FIREWALL:
        if not snapshot.read("ec2", region):
            return None
        running = any(
            identifier in machine.addresses and machine.may_answer for machine in snapshot.machines
        )
        if not running:
            return "The address is no longer used by a running instance of the account."
        return "No firewall rule opens a sensitive port to anyone on this address anymore."
    if kind == DATABASE:
        if not snapshot.read("rds", region):
            return None
        database = {d.host.lower(): d for d in snapshot.databases if d.host}.get(identifier)
        if database is None:
            return "The database is no longer in the account."
        return "The database no longer has a public address."
    if kind == AI_KEYS:
        if not snapshot.read("iam", ""):
            return None
        return "No long-lived key of the account can run AI models anymore."
    return None


def sync(account, check, snapshot: Snapshot, exposures: list[Exposure], *, when=None) -> dict:
    """Bring the account's assets and findings in line with one check."""
    when = when or timezone.now()
    counts = {"opened": 0, "reopened": 0, "updated": 0, "resolved": 0}
    assets = inventory(account, check, snapshot, when)
    seen = set()
    for exposure in exposures:
        asset = assets.get((exposure.kind, exposure.identifier))
        if asset is None:
            continue
        # Still exposed, so it never closes here, even where no finding opens (a decoy).
        seen.add((key_for(exposure.type), exposure.identifier))
        outcome = _open(account, check, exposure, asset, when)
        if outcome:
            counts[outcome] += 1
    active = Finding.objects.filter(
        organization=account.organization,
        fingerprint_id__in=list(KEYS),
        status__in=Finding.ACTIVE_STATUSES,
        change__cloud_account=account.pk,
    ).select_related("asset")
    for finding in active:
        if (finding.fingerprint_id, finding.asset.identifier) in seen:
            continue
        reason = _reason_to_close(finding, snapshot)
        if reason:
            finding.status = Finding.Status.RESOLVED
            finding.resolved_at = max(when, finding.first_seen)
            finding.resolution = reason
            if account.access != CloudAccount.Access.FILE:
                # A file is somebody's word (ADR 0026): only the account itself proves a fix.
                finding.verified_fixed_at = finding.resolved_at
                finding.verification = {
                    "source": "cloud",
                    "at": when.isoformat(),
                    "check": check.pk,
                    "account": account.account_id,
                }
            finding.save(
                update_fields=[
                    "status",
                    "resolved_at",
                    "resolution",
                    "verified_fixed_at",
                    "verification",
                    "updated_at",
                ]
            )
            counts["resolved"] += 1
    return counts
