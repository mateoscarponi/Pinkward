"""How current the exploitation data behind every priority are.

Priorities lean on CISA's catalog of exploited flaws (KEV) and FIRST's exploit predictions (EPSS).
The catalog is asked every two hours whether it changed, and both sync daily. If a sync keeps
failing, priorities quietly drift out of date, so the findings page says when each source last
updated and warns once one falls behind.
"""

from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from .models import SyncRun

STALE_AFTER = timedelta(days=3)  # a daily job: allow a couple of failed runs before warning
KEV_STALE_AFTER = timedelta(days=1)  # asked every two hours


def sources() -> list[dict]:
    now = timezone.now()
    off = set()
    if not settings.EU_KEV_URL:
        off.add(SyncRun.Source.EU_KEV)
    if not settings.SUPPORT_DATES_URL:
        off.add(SyncRun.Source.LIFECYCLE)
    result = []
    for source in SyncRun.Source:
        if source in off:
            continue
        limit = KEV_STALE_AFTER if source == SyncRun.Source.KEV else STALE_AFTER
        runs = SyncRun.objects.filter(source=source)
        last_ok = runs.filter(ok=True).values_list("started_at", flat=True).first()
        latest = runs.first()
        result.append(
            {
                "label": source.label,
                "last_ok": last_ok,
                "stale": last_ok is None or now - last_ok > limit,
                "last_error": latest.detail if latest is not None and not latest.ok else "",
            }
        )
    return result
