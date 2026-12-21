"""Bulk synchronisation of CISA KEV and FIRST EPSS (decision D4.4).

Both sources are fetched in bulk on a schedule; nothing is looked up per finding. EPSS is
filtered to the CVEs the platform actually references, which keeps the table tiny.
"""

from __future__ import annotations

import csv
import gzip
import io
import re
from collections.abc import Callable, Iterable
from datetime import date

import requests
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .models import CveContext, EpssScore, EuKevEntry, KevEntry, KevProduct, SyncRun

CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024


class SyncError(Exception):
    pass


def _headers() -> dict[str, str]:
    return {"User-Agent": settings.OUTBOUND_USER_AGENT}


def fetch_json(url: str) -> dict:
    response = requests.get(url, headers=_headers(), timeout=(10, 60))
    response.raise_for_status()
    if len(response.content) > MAX_DOWNLOAD_BYTES:
        raise SyncError("KEV feed is unexpectedly large")
    return response.json()


def fetch_gzip_lines(url: str) -> Iterable[str]:
    with requests.get(url, headers=_headers(), timeout=(10, 120), stream=True) as response:
        response.raise_for_status()
        raw = response.raw
        raw.decode_content = False
        with gzip.GzipFile(fileobj=raw) as decompressed:
            text = io.TextIOWrapper(decompressed, encoding="utf-8", errors="replace")
            read = 0
            for line in text:
                read += len(line)
                if read > MAX_DOWNLOAD_BYTES:
                    raise SyncError("EPSS file is unexpectedly large")
                yield line


def _parse_date(value: str | None) -> date | None:
    if not value:
        return None
    return date.fromisoformat(value[:10])


KEV_FIELDS = [
    "vendor_project",
    "product",
    "vulnerability_name",
    "date_added",
    "due_date",
    "short_description",
    "required_action",
    "known_ransomware_use",
    "forensic_triage",
    "notes",
    "cwes",
]


def link_products() -> None:
    """Tie every KEV entry to the products it is about, by the names CISA wrote and by the names
    in the CVE record ("Multiple Products" says nothing on its own)."""
    from knowledge.products import get_products

    catalogue = get_products()
    named = dict(CveContext.objects.exclude(affected={}).values_list("cve_id", "affected"))
    links = []
    for entry in KevEntry.objects.only("id", "cve_id", "vendor_project", "product"):
        ids = {p.id for p in catalogue.for_kev(entry.vendor_project, entry.product)}
        ids |= {p for p in named.get(entry.cve_id, {}) if catalogue.get(p)}
        links += [KevProduct(entry=entry, product_id=product) for product in sorted(ids)]
    with transaction.atomic():
        KevProduct.objects.all().delete()
        KevProduct.objects.bulk_create(links, batch_size=500)


def fetch_etag(url: str) -> str:
    """The version mark of a file, without downloading it."""
    response = requests.head(url, headers=_headers(), timeout=(10, 20), allow_redirects=True)
    response.raise_for_status()
    return response.headers.get("ETag", "")[:128]


def kev_unchanged(*, ask: Callable[[str], str] = fetch_etag) -> bool:
    """Whether CISA's file is the one we already have; the last sync then counts as current."""
    last = SyncRun.objects.filter(source=SyncRun.Source.KEV, ok=True).first()
    if last is None or not last.etag:
        return False
    try:
        same = ask(settings.KEV_FEED_URL) == last.etag
    except requests.RequestException:
        return False  # the sync itself records what went wrong
    if same:
        SyncRun.objects.filter(pk=last.pk).update(started_at=timezone.now())
    return same


def _ask_etag(url: str) -> str:
    try:
        return fetch_etag(url)
    except requests.RequestException:
        return ""


def sync_kev(
    *,
    url: str | None = None,
    fetch: Callable[[str], dict] = fetch_json,
    ask: Callable[[str], str] | None = None,
) -> SyncRun:
    run = SyncRun(source=SyncRun.Source.KEV)
    try:
        address = url or settings.KEV_FEED_URL
        # Asked first: if the file changes in between, the next pass simply reads it again.
        run.etag = ask(address) if ask else ""
        data = fetch(address)
        items = data.get("vulnerabilities") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise SyncError("feed has no vulnerabilities list")
        entries: dict[str, KevEntry] = {}
        for item in items:
            cve = str(item.get("cveID", ""))
            if not CVE_ID.match(cve):
                continue
            entries[cve] = KevEntry(
                cve_id=cve,
                vendor_project=str(item.get("vendorProject", ""))[:200],
                product=str(item.get("product", ""))[:200],
                vulnerability_name=str(item.get("vulnerabilityName", ""))[:300],
                date_added=_parse_date(item.get("dateAdded")) or date.today(),
                due_date=_parse_date(item.get("dueDate")),
                short_description=str(item.get("shortDescription", "")),
                required_action=str(item.get("requiredAction", "")),
                known_ransomware_use=str(item.get("knownRansomwareCampaignUse", ""))[:20],
                forensic_triage=str(item.get("forensicTriage", "")).lower() == "yes",
                notes=str(item.get("notes", ""))[:4000],
                cwes=[str(cwe)[:20] for cwe in item.get("cwes") or []][:20],
            )
        if not entries:
            raise SyncError("feed contained no valid entries")
        used = dict(KevEntry.objects.values_list("cve_id", "known_ransomware_use"))
        known = set(used)
        if len(entries) < len(known) / 2:
            raise SyncError(f"feed shrank from {len(known)} to {len(entries)} entries")
        first = not SyncRun.objects.filter(source=SyncRun.Source.KEV, ok=True).exists()
        with transaction.atomic():
            # Entries are updated in place, so that the date we first saw each one survives.
            KevEntry.objects.exclude(cve_id__in=entries).delete()
            KevEntry.objects.bulk_create(
                entries.values(),
                update_conflicts=True,
                unique_fields=["cve_id"],
                update_fields=KEV_FIELDS,
                batch_size=500,
            )
            link_products()
        run.new_cves = [] if first else sorted(set(entries) - known)
        run.now_ransomware = sorted(
            cve
            for cve, before in used.items()
            if cve in entries
            and before not in ("Known", "")
            and entries[cve].known_ransomware_use == "Known"
        )
        run.ok, run.records = True, len(entries)
        run.detail = f"catalog {data.get('catalogVersion', 'unknown')}"[:255]
    except (requests.RequestException, ValueError, SyncError) as exc:
        run.detail = f"{exc.__class__.__name__}: {exc}"[:255]
    run.save()
    return run


def sync_eu_kev(*, fetch: Callable[[str], dict] = fetch_json) -> SyncRun:
    """ENISA's own list, from the file that joins it with CISA's: ids and dates only."""
    from knowledge.products import get_products

    run = SyncRun(source=SyncRun.Source.EU_KEV)
    try:
        items = fetch(settings.EU_KEV_URL)
        if not isinstance(items, list):
            raise SyncError("the answer is not a list")
        entries = {}
        for item in items:
            cve = str(item.get("cveId", ""))
            if "eukev_kev" not in (item.get("sources") or []) or not CVE_ID.match(cve):
                continue
            maker, name = (str(item.get(key) or "")[:200] for key in ("vendorProject", "product"))
            found = get_products().for_kev(maker, name)
            entries[cve] = EuKevEntry(
                cve_id=cve,
                date_added=_parse_date(item.get("dateAdded")) or date.today(),
                products={product.id: True for product in found},
            )
        known = EuKevEntry.objects.count()
        if not entries or len(entries) < known / 2:
            raise SyncError(f"the list shrank from {known} to {len(entries)} entries")
        with transaction.atomic():
            EuKevEntry.objects.all().delete()
            EuKevEntry.objects.bulk_create(entries.values(), batch_size=500)
        run.ok, run.records = True, len(entries)
    except (requests.RequestException, ValueError, AttributeError, SyncError) as exc:
        run.detail = f"{exc.__class__.__name__}: {exc}"[:255]
    run.save()
    return run


def referenced_cves() -> set[str]:
    """CVE IDs of the knowledge base, of every product in the catalogue and of the imports."""
    from inventory.models import Observation
    from knowledge.registry import get_knowledge_base

    cves = set(get_knowledge_base().cve_ids())
    cves.update(KevProduct.objects.values_list("entry__cve_id", flat=True))
    cves.update(EuKevEntry.objects.exclude(products={}).values_list("cve_id", flat=True))
    for values in Observation.objects.exclude(cves=[]).values_list("cves", flat=True):
        cves.update(v for v in values if isinstance(v, str) and CVE_ID.match(v))
    return cves


def sync_epss(
    *,
    url: str | None = None,
    cves: set[str] | None = None,
    fetch_lines: Callable[[str], Iterable[str]] = fetch_gzip_lines,
) -> SyncRun:
    run = SyncRun(source=SyncRun.Source.EPSS)
    wanted = cves if cves is not None else referenced_cves()
    try:
        score_date = None
        rows: dict[str, tuple[float, float]] = {}
        header_seen = False
        for line in fetch_lines(url or settings.EPSS_CSV_URL):
            if line.startswith("#"):
                match = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", line)
                score_date = _parse_date(match.group(1)) if match else score_date
                continue
            if not header_seen:
                header_seen = True
                if line.strip().lower().startswith("cve"):
                    continue
            record = next(csv.reader([line]), None)
            if not record or len(record) < 3 or record[0] not in wanted:
                continue
            rows[record[0]] = (float(record[1]), float(record[2]))
        with transaction.atomic():
            for cve, (epss, percentile) in rows.items():
                EpssScore.objects.update_or_create(
                    cve_id=cve,
                    defaults={"epss": epss, "percentile": percentile, "score_date": score_date},
                )
        run.ok, run.records = True, len(rows)
        run.detail = f"{len(wanted)} referenced CVEs"
    except (requests.RequestException, ValueError, OSError, SyncError) as exc:
        run.detail = f"{exc.__class__.__name__}: {exc}"[:255]
    run.save()
    return run
