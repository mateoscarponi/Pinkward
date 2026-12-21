from __future__ import annotations

from collections.abc import Iterable

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from core.audit import record
from knowledge.registry import get_knowledge_base
from remediation import services as remediation

from . import tool_reports
from .importers import Row, RowError
from .models import Asset, ImportBatch, Observation
from .scanners import Information, ToolRow
from .scope_lock import ScopeIndex

MAX_ERROR_SAMPLES = 20
# Files about a whole cloud account or office suite, which need no address of yours to be useful.
BY_ACCOUNT = frozenset(
    {
        ImportBatch.Source.PROWLER,
        ImportBatch.Source.SCUBAGEAR,
        ImportBatch.Source.SCUBAGOGGLES,
    }
)


def _note_error(batch: ImportBatch, line: int, reason: str) -> None:
    if len(batch.errors) < MAX_ERROR_SAMPLES:
        batch.errors.append({"line": line, "reason": reason})


def _store_service(batch: ImportBatch, item: Row, scope, observed_at) -> Asset:
    """Add or refresh a service, with what the source saw of it, and its finding."""
    match = get_knowledge_base().classify(
        port=item.port,
        transport=item.transport,
        protocol=item.protocol,
        vendor=item.vendor,
        product=item.product,
    )
    asset, created = Asset.objects.get_or_create(
        organization=batch.organization,
        ip=item.ip,
        port=item.port,
        transport=item.transport,
        defaults={"scope": scope, "first_seen": observed_at, "last_seen": observed_at},
    )
    batch.assets_new += int(created)
    asset.scope = scope
    asset.first_seen = min(asset.first_seen, observed_at)
    asset.last_seen = max(asset.last_seen, observed_at)
    asset.last_source = batch.source
    for field in ("hostname", "country", "protocol", "vendor", "product", "version"):
        if asset.identity_by_owner and field in ("vendor", "product", "version"):
            continue  # what an owner wrote is worth more than a banner
        if getattr(item, field):
            setattr(asset, field, getattr(item, field))
    if match and match.confidence >= asset.confidence:
        asset.fingerprint_id = match.fingerprint.id
        asset.confidence = int(match.confidence)
    asset.save()
    if not asset.fingerprint_id:
        batch.rows_unclassified += 1

    observation = Observation.objects.create(
        asset=asset,
        batch=batch,
        observed_at=observed_at,
        source=batch.source,
        protocol=item.protocol,
        vendor=item.vendor,
        product=item.product,
        version=item.version,
        hostname=item.hostname,
        banner_excerpt=item.banner,
        cves=list(item.cves),
    )
    _count(batch, remediation.record_observation(asset, observation))
    return asset


def _count(batch: ImportBatch, outcome: str | None) -> None:
    if outcome in ("opened", "reopened", "resolved"):
        field = f"findings_{outcome}"
        setattr(batch, field, getattr(batch, field) + 1)


def _asset_of(batch: ImportBatch, row: ToolRow, index: ScopeIndex, accounts, when) -> Asset | None:
    """What a result of a tool is about, or None when it is not proven to be yours."""
    organization = batch.organization
    if row.account:
        account = accounts.get(row.account)
        return account and tool_reports.account_asset(organization, account, batch.source, when)
    if row.port:
        scope = index.match(row.ip, row.names[0] if row.names else "")
        if scope is None:
            return None
        service = Asset.objects.filter(
            organization=organization, ip=row.ip, port=row.port, transport=row.transport
        ).first()
        if service is None:
            hostname = row.names[0] if row.names else ""
            found = Row(row.ip, row.port, transport=row.transport, hostname=hostname)
            return _store_service(batch, found, scope, when)
        # Its source stays: that a scanner spoke of it does not make it the one that lists it.
        service.scope, service.last_seen = scope, max(service.last_seen, when)
        service.save(update_fields=["scope", "last_seen"])
        return service
    for name in row.names:
        if scope := index.match_name(name):
            return tool_reports.named_asset(organization, scope, name, batch.source, when)
    return None


@transaction.atomic
def run_import(
    organization,
    rows: Iterable[Row | ToolRow | Information | RowError],
    *,
    source: str,
    uploaded_by=None,
    filename: str = "",
    complete_snapshot: bool = False,
    request=None,
) -> ImportBatch:
    """Store in-scope rows as assets and observations, then update findings."""
    index = ScopeIndex(organization.scopes.active())
    accounts = tool_reports.connected(organization)
    if not index and not (accounts and source in BY_ACCOUNT):
        raise ValidationError("Verify at least one scope before importing exposure data.")
    batch = ImportBatch.objects.create(
        organization=organization,
        source=source,
        filename=filename[:255],
        uploaded_by=uploaded_by,
        # These say of each check whether it passed, so what is missing needs no guess.
        is_complete_snapshot=complete_snapshot and source not in BY_ACCOUNT,
    )
    now = timezone.now()
    seen_assets: set[int] = set()
    seen_findings: set[int] = set()
    latest_observed = None

    for item in rows:
        batch.rows_total += 1
        if batch.rows_total > settings.IMPORT_MAX_ROWS:
            batch.rows_total -= 1
            _note_error(batch, 0, f"row limit of {settings.IMPORT_MAX_ROWS} reached; rest ignored")
            break
        if isinstance(item, RowError):
            batch.rows_invalid += 1
            _note_error(batch, item.line, item.reason)
            continue
        if isinstance(item, Information):
            batch.rows_information += 1
            continue
        observed_at = item.observed_at or now
        if isinstance(item, ToolRow):
            observed_at = min(observed_at, now)  # the clock of someone's computer
            asset = _asset_of(batch, item, index, accounts, observed_at)
        else:
            scope = index.match(item.ip, item.hostname)
            asset = scope and _store_service(batch, item, scope, observed_at)
        if asset is None:
            # Discarded before storage: only the count is kept.
            batch.rows_out_of_scope += 1
            continue
        latest_observed = max(latest_observed or observed_at, observed_at)
        seen_assets.add(asset.pk)
        batch.rows_accepted += 1
        if isinstance(item, ToolRow):
            finding, outcome = tool_reports.record(asset, item, batch, observed_at)
            _count(batch, outcome)
            if finding is not None:
                seen_findings.add(finding.pk)

    # A file that was cut, or with lines we could not read, does not show that anything is gone.
    if batch.is_complete_snapshot and source in tool_reports.NAMES:
        if batch.errors:
            _note_error(batch, 0, "not everything could be read, so nothing was closed")
        else:
            batch.findings_resolved += tool_reports.close_unlisted(
                organization, source, seen_findings, latest_observed or now
            )
    elif batch.is_complete_snapshot:
        # The snapshot's own date is when the exposure was last known to be gone.
        batch.findings_resolved = remediation.resolve_unseen(
            organization, index.scopes, seen_assets, source=source, as_of=latest_observed or now
        )
    batch.save()
    from .outside import resolve_inventoried

    # A service only the network check had seen is in the inventory now (ADR 0011).
    resolve_inventoried(organization, list(seen_assets), source=source)
    from remediation import end_of_support
    from remediation.combinations import apply as apply_combinations

    end_of_support.refresh(organization)
    apply_combinations(organization)  # exposure chains across the organization's open findings
    from notices.workflow import refresh_outcomes

    refresh_outcomes(organization)
    record(
        "inventory.imported",
        request=request,
        actor=uploaded_by,
        organization=organization,
        target=batch,
        source=source,
        accepted=batch.rows_accepted,
        out_of_scope=batch.rows_out_of_scope,
        invalid=batch.rows_invalid,
    )
    return batch
