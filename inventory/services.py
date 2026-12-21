from __future__ import annotations

from collections.abc import Iterable

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from core.audit import record
from knowledge.registry import get_knowledge_base
from remediation import services as remediation

from .importers import Row, RowError
from .models import Asset, ImportBatch, Observation
from .scope_lock import ScopeIndex

MAX_ERROR_SAMPLES = 20


def _note_error(batch: ImportBatch, line: int, reason: str) -> None:
    if len(batch.errors) < MAX_ERROR_SAMPLES:
        batch.errors.append({"line": line, "reason": reason})


@transaction.atomic
def run_import(
    organization,
    rows: Iterable[Row | RowError],
    *,
    source: str,
    uploaded_by=None,
    filename: str = "",
    complete_snapshot: bool = False,
    request=None,
) -> ImportBatch:
    """Store in-scope rows as assets and observations, then update findings."""
    index = ScopeIndex(organization.scopes.active())
    if not index:
        raise ValidationError("Verify at least one scope before importing exposure data.")
    batch = ImportBatch.objects.create(
        organization=organization,
        source=source,
        filename=filename[:255],
        uploaded_by=uploaded_by,
        is_complete_snapshot=complete_snapshot,
    )
    knowledge = get_knowledge_base()
    now = timezone.now()
    seen_assets: set[int] = set()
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
        scope = index.match(item.ip, item.hostname)
        if scope is None:
            # Discarded before storage: only the count is kept.
            batch.rows_out_of_scope += 1
            continue

        observed_at = item.observed_at or now
        latest_observed = max(latest_observed or observed_at, observed_at)
        match = knowledge.classify(
            port=item.port,
            transport=item.transport,
            protocol=item.protocol,
            vendor=item.vendor,
            product=item.product,
        )
        asset, created = Asset.objects.get_or_create(
            organization=organization,
            ip=item.ip,
            port=item.port,
            transport=item.transport,
            defaults={"scope": scope, "first_seen": observed_at, "last_seen": observed_at},
        )
        batch.assets_new += int(created)
        asset.scope = scope
        asset.first_seen = min(asset.first_seen, observed_at)
        asset.last_seen = max(asset.last_seen, observed_at)
        asset.last_source = source
        for field in ("hostname", "country", "protocol", "vendor", "product", "version"):
            if asset.identity_by_owner and field in ("vendor", "product", "version"):
                continue  # what an owner wrote is worth more than a banner
            if getattr(item, field):
                setattr(asset, field, getattr(item, field))
        if match and match.confidence >= asset.confidence:
            asset.fingerprint_id = match.fingerprint.id
            asset.confidence = int(match.confidence)
        asset.save()
        seen_assets.add(asset.pk)
        batch.rows_accepted += 1
        if not asset.fingerprint_id:
            batch.rows_unclassified += 1

        observation = Observation.objects.create(
            asset=asset,
            batch=batch,
            observed_at=observed_at,
            source=source,
            protocol=item.protocol,
            vendor=item.vendor,
            product=item.product,
            version=item.version,
            hostname=item.hostname,
            banner_excerpt=item.banner,
            cves=list(item.cves),
        )
        outcome = remediation.record_observation(asset, observation)
        if outcome == "opened":
            batch.findings_opened += 1
        elif outcome == "reopened":
            batch.findings_reopened += 1

    if complete_snapshot:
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
