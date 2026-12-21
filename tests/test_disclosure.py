"""Reports from outside: the texts to publish, the record of reports and who reaches them."""

from datetime import UTC, date, datetime, timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from core import netsafe
from core.models import AuditEvent
from disclosure import texts
from disclosure.models import ReportingPolicy, ResearchReport
from inventory.models import Asset
from notices.contacts import parse_security_txt
from orgs.models import Membership
from posture import checks
from tests.test_inventory_import import verified_scope

NOW = datetime(2026, 12, 20, 9, tzinfo=UTC)
PATH = "/.well-known/security.txt"


def url(name, org, *args):
    return reverse(f"disclosure:{name}", args=[org.slug, *args])


@pytest.fixture
def org(member, client):
    user, org, _ = member(role=Membership.Role.ADMIN)
    client.force_login(user)
    now = timezone.now()
    scope = verified_scope(org, "example.com", kind="domain")
    for name, status in (("shop.example.com", "confirmed"), ("maybe.example.com", "candidate")):
        Asset.objects.create(
            organization=org,
            scope=scope,
            kind=Asset.Kind.HOSTNAME,
            identifier=name,
            status=status,
            first_seen=now,
            last_seen=now,
        )
    return org


@pytest.mark.django_db
def test_the_texts_cover_only_what_is_proven_and_promise_only_what_was_promised(org, client):
    data = {"contact": "security@example.com", "answer_days": 3}
    client.post(url("policy_save", org), data)
    response = client.get(url("overview", org))
    text = response.context["policy_text"]
    assert "shop.example.com" in text
    assert "maybe.example.com" not in text
    assert "legal action" not in text
    file = response.context["files"][0]["text"]
    assert parse_security_txt(file) == (["security@example.com"], False)
    answer = netsafe.FetchResult(200, file.encode(), False, "192.0.2.1", {})
    result = checks.check_security_txt("example.com", lambda h, p: answer, timezone.now())
    assert result.status == checks.PASS
    client.post(url("policy_save", org), {**data, "may_test": "on"})
    assert (
        "we will not take legal action" in client.get(url("overview", org)).context["policy_text"]
    )
    assert AuditEvent.objects.filter(action="disclosure.policy_saved").count() == 2


@pytest.mark.django_db
@pytest.mark.parametrize(
    "bad",
    [
        {"contact": "not an address"},
        {"contact": "http://example.com/form"},
        {"contact": "a@example.com\nExpires: 2099"},
        {"policy_url": "http://example.com/policy"},
        {"answer_days": 30},
    ],
)
def test_a_policy_that_cannot_be_published_is_refused(org, client, bad):
    client.post(
        url("policy_save", org), {"contact": "security@example.com", "answer_days": 3, **bad}
    )
    assert not ReportingPolicy.objects.exists()


@pytest.mark.django_db
def test_a_report_is_late_until_somebody_answers(org, client):
    data = {
        "received_on": timezone.localdate() - timedelta(days=9),
        "summary": "<script>alert(1)</script>",
        "state": "new",
    }
    client.post(url("report_new", org), data)
    report = ResearchReport.objects.get()
    response = client.get(url("overview", org))
    assert (response.context["waiting"], response.context["late"]) == (1, 1)
    assert "<script>alert(1)" not in response.content.decode()
    client.post(url("report", org, report.pk), {**data, "state": "not_ours"})
    report.refresh_from_db()
    assert report.answered_on == timezone.localdate()
    assert client.get(url("overview", org)).context["open"] == 0
    client.post(url("report_delete", org, report.pk))
    assert not ResearchReport.objects.exists()


def test_working_days_skip_the_weekend():
    friday = ResearchReport(received_on=date(2026, 12, 18))
    assert friday.answer_by(1) == date(2026, 12, 21)
    assert friday.answer_by(3) == date(2026, 12, 23)


@pytest.mark.django_db
def test_nobody_links_or_reads_what_is_not_theirs(org, client, member):
    other_user, other, _ = member(role=Membership.Role.ADMIN)
    foreign = Asset.objects.get(identifier="shop.example.com")
    report = ResearchReport.objects.create(organization=org, summary="x")
    client.force_login(other_user)
    assert client.get(url("overview", org)).status_code in (403, 404)
    assert client.get(url("report", other, report.pk)).status_code == 404
    response = client.post(
        url("report_new", other),
        {"received_on": "2026-12-01", "summary": "x", "state": "new", "asset": foreign.pk},
    )
    assert response.status_code == 200
    assert not ResearchReport.objects.filter(organization=other).exists()
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    assert client.get(url("overview", org)).status_code == 200
    assert client.post(url("report_new", org), {}).status_code in (403, 404)


# --- The check of the published file --------------------------------------------------------------


def site(pages):
    asked = []

    def fetch(host, path):
        asked.append(host + path)
        status, headers = pages[host + path]
        body = texts.security_txt(ReportingPolicy(contact="a@example.com"), host, now=NOW)
        return netsafe.FetchResult(status, body.encode(), False, "192.0.2.1", headers)

    return fetch, asked


@pytest.mark.parametrize(
    ("location", "status", "requests"),
    [
        ("https://www.example.com/.well-known/security.txt", checks.PASS, 2),
        ("/security.txt", checks.PASS, 2),
        ("https://example.net/security.txt", checks.INFO, 1),
        ("http://example.com/security.txt", checks.INFO, 1),
        ("https://example.com:8443/security.txt", checks.INFO, 1),
        ("https://notexample.com/security.txt", checks.INFO, 1),
        (PATH, checks.WARN, 3),
    ],
)
def test_redirects_stay_on_the_same_site(location, status, requests):
    fetch, asked = site(
        {
            "example.com" + PATH: (301, {"location": location}),
            "www.example.com" + PATH: (200, {"content-type": "text/plain; charset=utf-8"}),
            "example.com/security.txt": (200, {}),
        }
    )
    assert checks.check_security_txt("example.com", fetch, NOW).status == status
    assert len(asked) == requests


def test_a_date_too_far_and_a_web_page_are_noticed():
    fetch, _ = site({"example.com" + PATH: (200, {"content-type": "text/html"})})
    assert "plain text" in checks.check_security_txt("example.com", fetch, NOW).summary
    early = NOW - timedelta(days=400)
    assert "more than a year" in checks.check_security_txt("example.com", fetch, early).summary
