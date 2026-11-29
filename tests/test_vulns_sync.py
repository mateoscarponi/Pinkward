from datetime import date

import pytest
import requests

from vulns.models import EpssScore, KevEntry, SyncRun
from vulns.sync import referenced_cves, sync_epss, sync_kev

pytestmark = pytest.mark.django_db

KEV_FEED = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.11.27",
    "dateReleased": "2026-11-27T00:00:00Z",
    "count": 3,
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-36260",
            "vendorProject": "Hikvision",
            "product": "Hikvision Products",
            "vulnerabilityName": "Hikvision Improper Input Validation",
            "dateAdded": "2022-01-10",
            "shortDescription": "Command injection.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2022-01-24",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "",
            "cwes": ["CWE-20"],
        },
        {"cveID": "CVE-2017-7921", "dateAdded": "2026-03-05", "dueDate": "2026-03-26"},
        {"cveID": "not-a-cve", "dateAdded": "2026-03-05"},
    ],
}


def test_kev_sync_replaces_the_catalogue():
    KevEntry.objects.create(cve_id="CVE-2000-0001", date_added=date(2020, 1, 1))
    run = sync_kev(fetch=lambda url: KEV_FEED)
    assert run.ok
    assert run.records == 2
    assert set(KevEntry.objects.values_list("cve_id", flat=True)) == {
        "CVE-2021-36260",
        "CVE-2017-7921",
    }
    entry = KevEntry.objects.get(cve_id="CVE-2021-36260")
    assert entry.due_date == date(2022, 1, 24)
    assert "2026.11.27" in run.detail


@pytest.mark.parametrize("payload", [{}, {"vulnerabilities": "nope"}, {"vulnerabilities": []}])
def test_bad_kev_payloads_keep_existing_data(payload):
    KevEntry.objects.create(cve_id="CVE-2000-0001", date_added=date(2020, 1, 1))
    run = sync_kev(fetch=lambda url: payload)
    assert not run.ok
    assert KevEntry.objects.filter(cve_id="CVE-2000-0001").exists()


def test_network_errors_are_recorded():
    def fail(url):
        raise requests.ConnectionError("offline")

    run = sync_kev(fetch=fail)
    assert not run.ok
    assert "ConnectionError" in run.detail
    assert SyncRun.objects.filter(source="kev", ok=False).exists()


def test_epss_sync_keeps_only_referenced_cves():
    lines = [
        "#model_version:v2026.06.15,score_date:2026-11-27T00:00:00+0000\n",
        "cve,epss,percentile\n",
        "CVE-2021-36260,0.99869,0.99979\n",
        "CVE-1999-0001,0.01,0.1\n",
    ]
    run = sync_epss(cves={"CVE-2021-36260"}, fetch_lines=lambda url: iter(lines))
    assert run.ok
    assert run.records == 1
    score = EpssScore.objects.get()
    assert (score.cve_id, score.epss, score.score_date) == (
        "CVE-2021-36260",
        0.99869,
        date(2026, 11, 27),
    )


def test_referenced_cves_include_the_knowledge_base():
    assert {"CVE-2017-7921", "CVE-2021-36260"} <= referenced_cves()
