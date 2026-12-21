"""Who says a flaw is used, CISA's table of deadlines, the rule in hours and the forensic triage."""

from datetime import UTC, date, datetime, timedelta
from itertools import product

import pytest
from django.urls import reverse
from django.utils import timezone

from inventory.importers import Row
from inventory.models import ImportBatch
from inventory.services import run_import
from knowledge.deadlines import FACTS, get_table, load
from knowledge.schema import SchemaError
from metrics.compute import organization_summary
from orgs.models import Membership
from remediation import lifecycle, sla
from remediation.models import Finding
from remediation.prioritization import exploitation_for
from remediation.services import reprioritize
from tests.test_inventory_import import verified_scope
from vulns import freshness, sync
from vulns.models import CveContext, EuKevEntry, KevEntry, SyncRun

YES, NO = True, False
# Table 1 of BOD 26-04, typed again from the order: exposed, KEV, automatable, total impact.
TABLE_1 = {
    (YES, YES, YES, YES): (3, True),
    (YES, YES, YES, NO): (3, False),
    (YES, YES, NO, YES): (3, True),
    (YES, YES, NO, NO): (14, False),
    (YES, NO, YES, YES): (3, False),
    (YES, NO, YES, NO): (14, False),
    (YES, NO, NO, YES): (14, False),
    (YES, NO, NO, NO): (60, False),
    (NO, YES, YES, YES): (3, True),
    (NO, YES, YES, NO): (14, False),
    (NO, YES, NO, YES): (14, False),
    (NO, YES, NO, NO): (14, False),
    (NO, NO, YES, YES): (60, False),
    (NO, NO, YES, NO): (60, False),
    (NO, NO, NO, YES): (None, False),
    (NO, NO, NO, NO): (None, False),
}


def test_the_table_is_the_one_of_the_order_and_a_worse_fact_never_gives_more_time():
    table = get_table()
    assert {facts: (row.days, row.triage) for facts, row in table.rows.items()} == TABLE_1
    for facts in product((YES, NO), repeat=4):
        for index in range(4):
            if not facts[index]:
                worse = (*facts[:index], YES, *facts[index + 1 :])
                days = [table.rows[f].days or 10_000 for f in (worse, facts)]
                assert days[0] <= days[1], (FACTS[index], facts)


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("row: 16, exposed: false", "row: 16, exposed: true", "one row for each"),
        ("days: 60", "days: 0", "days"),
        ("kev: true", "kev: 1", "yes or no"),
        ("triage: true", "why: true", "why"),
        ("name: ", "title: ", "nothing else"),
    ],
)
def test_a_broken_table_is_refused(tmp_path, old, new, message):
    from knowledge.deadlines import PATH

    path = tmp_path / "deadlines.yaml"
    path.write_text(PATH.read_text(encoding="utf-8").replace(old, new, 1), encoding="utf-8")
    with pytest.raises(SchemaError, match=message):
        load(path)


def test_other_sources_raise_the_level_once():
    assert exploitation_for(baseline="none", kev_cves=set(), attacked={"CVE-2026-1": "ENISA"}) == (
        "active",
        "CVE-2026-1: attackers use it, according to ENISA.",
    )
    assert exploitation_for(baseline="none", kev_cves=set(), demonstrated={"CVE-2026-1"})[0] == (
        "public"
    )
    level, reason = exploitation_for(
        baseline="public", kev_cves={"CVE-2026-1"}, attacked={"CVE-2026-2": "ENISA"}
    )
    assert level == "active"
    assert "KEV" in reason


# --- With a finding ------------------------------------------------------------------------------

CVE = "CVE-2026-99001"


@pytest.fixture
def forti(member):
    """A FortiOS service, and a way to say what is known of a flaw of it."""
    user, org, _ = member(role=Membership.Role.ADMIN)
    verified_scope(org, "192.0.2.0/24")

    def make(*, kev=None, eu=None, triage=False, **context):
        if kev:
            KevEntry.objects.create(
                cve_id=CVE,
                vendor_project="Fortinet",
                product="FortiOS",
                date_added=kev,
                forensic_triage=triage,
            )
        if eu:
            EuKevEntry.objects.create(cve_id=CVE, date_added=eu, products={"fortios": True})
        CveContext.objects.create(
            cve_id=CVE,
            affected={"fortios": [{"from": "7.2.0", "before": "7.2.7"}]},
            fetched_at=timezone.now(),
            **context,
        )
        sync.link_products()
        run_import(
            org,
            [
                Row(
                    ip="192.0.2.10",
                    port=443,
                    vendor="Fortinet",
                    product="FortiOS",
                    version="7.2.5",
                    protocol="ssl-vpn",
                )
            ],
            source=ImportBatch.Source.ACTIVE,
        )
        return Finding.objects.get(organization=org, fingerprint_id="ssl-vpn-gateway")

    return user, org, make


def cve_of(finding):
    return next(cve for cve in finding.cves if cve["id"] == CVE)


@pytest.mark.django_db
def test_a_flaw_only_europe_lists_counts_and_the_page_says_who_says_so(forti, client):
    user, org, make = forti
    finding = make(eu=date(2026, 12, 1), exploitation="active")
    assert finding.decision["inputs"]["exploitation"] == "active"
    cve = cve_of(finding)
    assert (cve["kev"], cve["eu"], cve["active"], cve["own"]) == (False, True, True, True)
    assert [(s["source"], s["since"]) for s in finding.decision["signals"]] == [
        ("ENISA EU KEV", "2026-12-01"),
        ("CISA analysts (Vulnrichment)", ""),
    ]
    client.force_login(user)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "Who says so" in page
    assert "Listed by ENISA (EU)" in page


def alone(finding):
    """The deadline as if this flaw were the only one: the knowledge base ties others to it."""
    finding.cves = [cve_of(finding)]
    return sla.basis(finding)


def targets(org, user, *, profile="own", hours=None):
    days = {"immediate": 3, "urgent": 14, "planned": 60, "monitor": None}
    lifecycle.set_targets(
        org, days=sla.Targets(days, profile=profile, hours=hours), user=user, request=None
    )


@pytest.mark.django_db
def test_the_table_sets_the_deadline_from_the_day_of_the_listing(forti):
    user, org, make = forti
    finding = make(kev=date(2026, 12, 10), automatable=False, total_impact=False)
    Finding.objects.filter(pk=finding.pk).update(
        first_seen=datetime(2026, 11, 1, tzinfo=UTC), opened_at=datetime(2026, 11, 1, tzinfo=UTC)
    )
    targets(org, user, profile="bod-26-04")
    finding.refresh_from_db()
    basis = alone(finding)
    assert (basis.rule, basis.row.row, basis.listed, basis.assumed) == ("bod-26-04", 4, True, ())
    assert basis.due == datetime(2026, 12, 24, tzinfo=UTC)
    # Nobody said more about the flaw: the worst is assumed, and shown as assumed.
    CveContext.objects.filter(cve_id=CVE).update(automatable=None, total_impact=None)
    reprioritize()
    finding.refresh_from_db()
    basis = alone(finding)
    assert basis.row.days == 3
    assert basis.row.triage
    assert len(basis.assumed) == 2
    assert sla.needs_triage(finding)
    # Restricted, and without the listing: at the next upgrade, so no date.
    finding.cves = [{**cve_of(finding), "kev": False, "added": "", "automatable": False}]
    finding.decision["inputs"]["exposure"] = "controlled"
    assert sla.basis(finding).due is None


@pytest.mark.django_db
def test_hours_only_shorten_and_only_what_is_open_and_attacked(forti):
    user, org, make = forti
    finding = make(kev=date(2026, 1, 1))
    targets(org, user, hours=24)
    finding.refresh_from_db()
    start = sla.start_of(finding)
    assert finding.due_at == start + timedelta(hours=24)
    assert sla.basis(finding).rule == "hours"
    finding.decision["inputs"]["exposure"] = "controlled"
    assert sla.basis(finding).rule == "priority"
    finding.decision["inputs"].update(exposure="open", exploitation="public")
    assert sla.basis(finding).rule == "priority"
    targets(org, user)
    finding.refresh_from_db()
    assert finding.due_at == start + timedelta(days=sla.targets_for(org)[finding.priority])


@pytest.mark.django_db
def test_the_triage_comes_before_the_patch_and_is_kept(forti, client, member):
    user, org, make = forti
    finding = make(kev=date(2026, 12, 1), triage=True)
    page_url = reverse("remediation:detail", args=[org.slug, finding.pk])
    url = reverse("remediation:triage", args=[org.slug, finding.pk])
    client.force_login(user)
    assert "Look for an intrusion before you patch" in client.get(page_url).content.decode()
    client.post(url, {"outcome": "clean", "note": " "})
    client.post(url, {"outcome": "maybe", "note": "Looked"})
    finding.refresh_from_db()
    assert finding.triage == {}
    client.post(url, {"outcome": "clean", "note": "Read the sign-in log since November"})
    finding.refresh_from_db()
    assert finding.triage["outcome"] == "clean"
    assert "Read the sign-in log since November" in client.get(page_url).content.decode()
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    assert client.post(url, {"outcome": "clean", "note": "x"}).status_code == 403


@pytest.mark.django_db
def test_an_administrator_chooses_the_rules(forti, client):
    user, org, make = forti
    make(kev=date(2026, 12, 1))
    url = reverse("remediation:targets", args=[org.slug])
    client.force_login(user)
    data = {"immediate_days": 3, "urgent_days": 14, "planned_days": 60, "monitor_days": ""}
    client.post(url, {**data, "exploited_hours": "48", "profile": "bod-26-04"})
    chosen = sla.targets_for(org)
    assert (chosen.hours, chosen.profile) == (48, "bod-26-04")
    page = client.get(url).content.decode()
    assert "it here is not legal compliance" in page
    assert "3 days, and look for an intrusion" in page
    assert client.post(url, {**data, "exploited_hours": "5", "profile": "own"}).status_code == 400


@pytest.mark.django_db
def test_hours_from_the_listing_to_a_proven_fix(forti):
    _, org, make = forti
    finding = make(kev=date(2026, 12, 10))
    assert organization_summary(org)["median_hours_listed_to_verified"] is None
    Finding.objects.filter(pk=finding.pk).update(
        first_seen=datetime(2026, 11, 1, tzinfo=UTC),
        status=Finding.Status.RESOLVED,
        resolved_at=datetime(2026, 12, 12, 6, tzinfo=UTC),
        verified_fixed_at=datetime(2026, 12, 12, 6, tzinfo=UTC),
    )
    summary = organization_summary(org)
    assert (summary["median_hours_listed_to_verified"], summary["listed_and_verified"]) == (54, 1)


# --- ENISA's list --------------------------------------------------------------------------------


def dump(*cves, sources=("eukev_kev",)):
    return [
        {
            "cveId": cve,
            "dateAdded": "2026-01-27",
            "vendorProject": "Fortinet",
            "product": "FortiOS",
            "sources": list(sources),
        }
        for cve in cves
    ]


@pytest.mark.django_db
def test_only_the_european_entries_are_kept():
    answer = [*dump("CVE-2025-59719", "bad"), *dump("CVE-2024-1111", sources=("cisa_kev",))]
    run = sync.sync_eu_kev(fetch=lambda url: answer)
    assert (run.ok, run.records) == (True, 1)
    entry = EuKevEntry.objects.get()
    assert (entry.cve_id, entry.date_added, entry.products) == (
        "CVE-2025-59719",
        date(2026, 1, 27),
        {"fortios": True},
    )
    assert "CVE-2025-59719" in sync.referenced_cves()
    for broken in ({"error": "down"}, [], ["text"], dump("CVE-2024-1111", sources=("cisa_kev",))):
        run = sync.sync_eu_kev(fetch=lambda url, broken=broken: broken)
        assert not run.ok
        assert EuKevEntry.objects.count() == 1


@pytest.mark.django_db
def test_a_source_turned_off_is_not_reported_as_late(settings):
    settings.EU_KEV_URL = ""
    labels = {source["label"] for source in freshness.sources()}
    assert SyncRun.Source.EU_KEV.label not in labels
