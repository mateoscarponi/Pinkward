"""What CISA says about each flaw of the products in the catalogue, and the versions it affects.

The source is CISA's Vulnrichment (R19.3): CVE records in the public domain, one file per flaw, no
key and no account. The platform ships a compact copy (``data/cve_context.json``), so it works
offline from the first day, and then fetches only the entries CISA added since.

**What is asked for never depends on what an organization runs**: the list is every exploited flaw
of every product in ``knowledge/products.yaml`` (D19.3).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import requests
from django.conf import settings
from django.utils import timezone

from knowledge import versions
from knowledge.products import get_products

from .models import CveContext, EuKevEntry, KevEntry, KevProduct, SyncRun

SNAPSHOT = Path(__file__).resolve().parent / "data" / "cve_context.json"
MAX_RECORD_BYTES = 5 * 1024 * 1024
MAX_PER_RUN = 60
REFRESH_AFTER = timedelta(days=60)
RETRY_AFTER = timedelta(days=2)  # a record with nothing in it yet
MAX_RANGES = 60


def record_url(cve_id: str) -> str:
    """The address of one record: ``2025/20xxx/CVE-2025-20333.json``."""
    _, year, number = cve_id.split("-")
    return f"{settings.CVE_RECORDS_URL.rstrip('/')}/{year}/{number[:-3]}xxx/{cve_id}.json"


def fetch_record(cve_id: str) -> dict | None:
    response = requests.get(
        record_url(cve_id),
        headers={"User-Agent": settings.OUTBOUND_USER_AGENT},
        timeout=(10, 30),
        allow_redirects=False,
    )
    if response.status_code == 404:
        return None
    response.raise_for_status()
    if response.status_code != 200 or len(response.content) > MAX_RECORD_BYTES:
        raise ValueError(f"unexpected answer for {cve_id}")
    return response.json()


def _text(value) -> str:
    return str(value or "").strip()[:60]


def _ranges(affected: dict) -> list[dict]:
    ranges: list[dict] = []
    singles: dict[tuple[int, ...], list[str]] = {}
    for item in affected.get("versions") or []:
        if not isinstance(item, dict):
            continue
        start, before = _text(item.get("version")), _text(item.get("lessThan"))
        upto = _text(item.get("lessThanOrEqual"))
        for change in item.get("changes") or []:
            if change.get("status") == "unaffected" and versions.parse(_text(change.get("at"))):
                ranges.append({"fix": _text(change["at"])})
        first, last = versions.parse(start), versions.parse(before or upto)
        if item.get("status") != "affected":
            if item.get("status") == "unaffected" and not (before or upto) and len(first or ()) > 2:
                ranges.append({"fix": start})
            continue
        if before or upto:
            if last is None:
                continue
            end = before or upto
            if first and last < first:
                # Some makers write "14.1" with "before 8.50", which means 14.1-8.50.
                end = f"{start}-{end}"
            ranges.append({"from": start if first else "0", "before" if before else "upto": end})
        elif first and len(first) > 1:
            singles.setdefault(first[:2], []).append(start)
    # Cisco lists releases one by one, hundreds of them: the first and the last of each line.
    for line in singles.values():
        line.sort(key=versions.parse)
        ranges.append({"from": line[0], "upto": line[-1]} if len(line) > 1 else {"from": line[0]})
    return ranges


def extract(record: dict) -> dict:
    """The few facts the platform uses of a CVE record (format 5)."""
    containers = record.get("containers") or {}
    cisa = next(
        (c for c in containers.get("adp") or [] if "vulnrichment" in _text(c.get("title")).lower()),
        {},
    )
    options: dict[str, str] = {}
    for metric in cisa.get("metrics") or []:
        other = metric.get("other") or {}
        if other.get("type") == "ssvc":
            for option in (other.get("content") or {}).get("options") or []:
                options |= {str(k): str(v).lower() for k, v in option.items()}
    affected: dict[str, list[dict]] = {}
    for container in (containers.get("cna") or {}, cisa):
        for item in container.get("affected") or []:
            name = f"{_text(item.get('vendor'))} {str(item.get('product') or '')[:200]}"
            for product in get_products().named_in(name):
                found = affected.setdefault(product.id, [])
                found += [r for r in _ranges(item) if r not in found]
    flag = {"yes": True, "no": False, "total": True, "partial": False}
    exploitation = options.get("Exploitation", "")
    return {
        "exploitation": exploitation if exploitation in ("none", "poc", "active") else "",
        "automatable": flag.get(options.get("Automatable", "")),
        "total_impact": flag.get(options.get("Technical Impact", "")),
        "affected": {key: value[:MAX_RANGES] for key, value in sorted(affected.items())},
    }


def load_snapshot() -> int:
    """Store the records shipped with the platform that are not stored yet, or are older."""
    data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    taken = datetime.fromisoformat(data["taken_on"]).replace(tzinfo=UTC)
    kept = set(CveContext.objects.filter(fetched_at__gte=taken).values_list("cve_id", flat=True))
    rows = [
        CveContext(cve_id=cve, fetched_at=taken, **facts)
        for cve, facts in data["records"].items()
        if cve not in kept
    ]
    CveContext.objects.bulk_create(
        rows,
        update_conflicts=True,
        unique_fields=["cve_id"],
        update_fields=["exploitation", "automatable", "total_impact", "affected", "fetched_at"],
        batch_size=500,
    )
    return len(rows)


def wanted() -> list[str]:
    """Flaws of the catalogue's products with no record yet, then the oldest records."""
    listed = set(KevProduct.objects.values_list("entry__cve_id", flat=True))
    # Only the CVE record says which products those are.
    listed |= set(
        KevEntry.objects.filter(product__iexact="multiple products").values_list(
            "cve_id", flat=True
        )
    )
    listed |= set(EuKevEntry.objects.exclude(products={}).values_list("cve_id", flat=True))
    now = timezone.now()
    held, due = {}, {}
    for cve, exploitation, fetched in CveContext.objects.values_list(
        "cve_id", "exploitation", "fetched_at"
    ):
        held[cve] = fetched
        due[cve] = fetched + (REFRESH_AFTER if exploitation else RETRY_AFTER)
    missing = sorted(listed - held.keys(), reverse=True)
    old = sorted((cve for cve in listed & held.keys() if due[cve] < now), key=held.get)
    return (missing + old)[:MAX_PER_RUN]


def sync_context(
    *, fetch: Callable[[str], dict | None] = fetch_record, pause: float = 0.1
) -> SyncRun:
    run = SyncRun(source=SyncRun.Source.CONTEXT, ok=True)
    try:
        load_snapshot()
        for cve in wanted() if settings.CVE_RECORDS_URL else []:
            record = fetch(cve)
            facts = extract(record) if isinstance(record, dict) else {}
            # A flaw with no record yet is stored empty, and asked for again later.
            CveContext.objects.update_or_create(
                cve_id=cve, defaults={**facts, "fetched_at": timezone.now()}
            )
            run.records += 1
            time.sleep(pause)
        run.detail = f"{CveContext.objects.count()} records"
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as exc:
        run.ok = False
        run.detail = f"{exc.__class__.__name__}: {exc}"[:255]
    run.save()
    return run
