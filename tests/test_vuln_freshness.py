"""The findings page says how current the exploitation data behind its priorities are."""

from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from vulns import freshness
from vulns.models import SyncRun

pytestmark = pytest.mark.django_db
KEV, EPSS = SyncRun.Source.KEV, SyncRun.Source.EPSS


def _run(source, *, ok=True, days_ago=0, detail=""):
    run = SyncRun.objects.create(source=source, ok=ok, records=10 if ok else 0, detail=detail)
    SyncRun.objects.filter(pk=run.pk).update(started_at=timezone.now() - timedelta(days=days_ago))


def _by_label():
    return {source["label"]: source for source in freshness.sources()}


def test_sources_never_loaded_are_stale():
    assert all(source["stale"] and source["last_ok"] is None for source in freshness.sources())


def test_a_recent_successful_sync_is_current():
    _run(KEV)
    _run(EPSS, days_ago=1)
    _run(SyncRun.Source.CONTEXT, days_ago=1)
    _run(SyncRun.Source.EU_KEV, days_ago=1)
    _run(SyncRun.Source.LIFECYCLE, days_ago=1)
    assert not any(source["stale"] for source in freshness.sources())


def test_failures_since_the_last_success_are_reported_once_it_is_old():
    _run(KEV, days_ago=5)
    _run(KEV, ok=False, days_ago=0, detail="HTTP 503 from the feed")
    kev = _by_label()["CISA KEV"]
    assert kev["stale"]
    assert kev["last_error"] == "HTTP 503 from the feed"


def test_findings_page_shows_dates_and_warns_about_stale_data(client, member):
    user, org, _ = member()
    _run(KEV, days_ago=5)
    _run(EPSS)
    client.force_login(user)

    page = client.get(reverse("remediation:list", args=[org.slug])).content.decode()

    assert "FIRST EPSS updated" in page
    assert "CISA KEV has not updated since" in page
    assert "FIRST EPSS has not updated" not in page
