import gzip
import io

import pytest
from django.core.management import call_command

from vulns import sync, tasks
from vulns.models import SyncRun

pytestmark = pytest.mark.django_db


class FakeResponse:
    def __init__(self, content: bytes):
        self.content = content
        self.raw = io.BytesIO(content)

    def raise_for_status(self):
        return None

    def json(self):
        import json

        return json.loads(self.content)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_fetchers_use_timeouts_and_identify_the_client(monkeypatch):
    calls = []

    def fake_get(url, headers, timeout, stream=False):
        calls.append((url, headers, timeout, stream))
        if url.endswith(".gz"):
            return FakeResponse(gzip.compress(b"#score_date:2026-11-27\ncve,epss,percentile\n"))
        return FakeResponse(b'{"vulnerabilities": []}')

    monkeypatch.setattr(sync.requests, "get", fake_get)
    assert sync.fetch_json("https://example.org/kev.json") == {"vulnerabilities": []}
    assert list(sync.fetch_gzip_lines("https://example.org/epss.csv.gz"))[1].startswith("cve")
    assert all(call[2] for call in calls)
    assert all("User-Agent" in call[1] for call in calls)


def test_task_and_command_run_both_syncs(monkeypatch, settings):
    settings.EU_KEV_URL = settings.SUPPORT_DATES_URL = ""

    def fake_kev(ask=None):
        return SyncRun.objects.create(source="kev", ok=True, records=2)

    def fake_epss():
        return SyncRun.objects.create(source="epss", ok=True, records=1)

    monkeypatch.setattr(tasks, "sync_kev", fake_kev)
    monkeypatch.setattr(tasks, "sync_epss", fake_epss)
    monkeypatch.setattr(
        tasks,
        "sync_context",
        lambda: SyncRun.objects.create(source="context", ok=True, records=3),
    )
    assert tasks.sync_vulnerability_context() == {
        "kev": 2,
        "new_in_kev": 0,
        "context": 3,
        "epss": 1,
        "reprioritised": 0,
        "alerts": 0,
    }

    out = io.StringIO()
    call_command("sync_vulnerability_context", stdout=out)
    assert "CISA KEV: ok, 2 records" in out.getvalue()
