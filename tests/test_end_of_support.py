"""Until when a maker fixes what an organization runs, and the finding once it stopped."""

from datetime import date, timedelta
from types import SimpleNamespace

import pytest
from django.urls import reverse
from django.utils import timezone

from inventory.importers import Row
from inventory.models import Asset, ImportBatch
from inventory.services import run_import
from knowledge import support_dates
from knowledge.products import get_products
from knowledge.schema import SchemaError
from orgs.models import Membership
from remediation import end_of_support
from remediation.models import Finding
from tests.test_inventory_import import verified_scope
from vulns import support
from vulns.models import Lifecycle, SyncRun

pytestmark = pytest.mark.django_db
DAY = date(2026, 12, 20)


def thing(vendor="", product="", version="", support_ends=None):
    return SimpleNamespace(
        vendor=vendor, product=product, version=version, support_ends=support_ends
    )


@pytest.fixture
def dates(monkeypatch):
    """Three lines of FortiOS and nothing else, whatever the shipped copy says."""
    lines = [
        {"line": "7.6", "ended": False, "ends": "2030-01-25"},
        {"line": "7.4", "ended": False, "ends": "2027-11-11"},
        {"line": "7.2", "ended": False, "ends": "2026-12-20"},
    ]
    monkeypatch.setattr(
        support,
        "_snapshot",
        lambda: {
            "taken_on": "2026-12-20",
            "products": {"fortios": {"name": "fortios", "lines": lines}},
        },
    )
    monkeypatch.setattr(support, "get_dates", dict)
    return lines


@pytest.mark.parametrize(
    ("version", "state", "line"),
    [
        ("7.6.1", "supported", "7.6"),
        ("v7.4.8 build2795", "soon", "7.4"),
        ("7.2.5", "ended", "7.2"),  # the last day is over when it arrives
        ("7.20.1", "unknown", ""),
        ("7", "unknown", ""),
        ("", "unknown", ""),
    ],
)
def test_a_version_belongs_to_its_own_line_only(dates, version, state, line):
    day = date(2026, 12, 20) if version != "v7.4.8 build2795" else date(2027, 1, 1)
    found = support.status(thing("Fortinet", "FortiOS", version), day)
    assert (found.state, found.line) == (state, line)
    if state == "unknown":
        assert found.why
    if state == "ended":
        assert found.current == ("7.6", "7.4")
        assert found.url == "https://endoflife.date/fortios"


def test_what_the_owner_wrote_comes_first_and_not_known_is_said(dates):
    own = thing("Fortinet", "FortiOS", "7.2.5", support_ends=date(2028, 1, 1))
    assert support.status(own, DAY).state == "supported"
    assert support.status(thing("Acme", "Router 9", "1.0"), DAY).why == (
        "This product is not in our catalogue."
    )
    assert support.status(thing(), DAY).why == "Nobody wrote what it is."
    assert support.status(thing("Draytek", "Vigor", "4.1"), DAY).state == "unknown"


def test_the_dates_read_by_hand_win_and_models_are_whole_words(dates, monkeypatch):
    row = support_dates.Row(
        product="cisco-rv",
        models=("rv340",),
        ends=date(2025, 1, 1),
        source="https://maker.example/eol",
        checked=DAY,
    )
    line = support_dates.Row(
        product="fortios",
        line="7.6",
        ends=date(2026, 1, 1),
        source="https://maker.example/eol",
        checked=DAY,
    )
    monkeypatch.setattr(support, "get_dates", lambda: {"cisco-rv": (row,), "fortios": (line,)})
    found = support.status(thing("Cisco", "RV340", ""), DAY)
    assert (found.state, found.line) == ("ended", "RV340")
    assert "own page" in found.source
    assert support.status(thing("Cisco", "RV345", ""), DAY).state == "unknown"
    assert support.status(thing("Fortinet", "FortiOS", "7.6.2"), DAY).state == "ended"


def test_the_shipped_files_are_sound():
    shipped = support._snapshot()
    mapped = {p.id for p in get_products().all() if p.eol}
    assert set(shipped["products"]) == mapped
    for item in shipped["products"].values():
        for line in item["lines"]:
            assert set(line) <= {"line", "ended", "ends", "extended", "latest", "latest_on"}
    for rows in support_dates.load().values():
        for row in rows:
            assert row.checked <= timezone.now().date()


def test_real_names_find_their_dates():
    for vendor, product, version, line, state in (
        ("Cisco", "ASA Software", "9.16(4)57", "9.16", "ended"),
        ("Check Point", "Quantum Security Gateway", "R81.10", "81.10", "ended"),
        ("Check Point", "Quantum Security Gateway", "R82", "82", "supported"),
        ("Citrix", "NetScaler Gateway", "13.0-92.21", "13.0", "ended"),
        ("SonicWall", "SMA 210", "", "SMA 210", "ended"),
        ("Sophos", "XG Firewall", "20.0.2", "20.0", "ended"),
        ("Synacor", "Zimbra Collaboration", "8.8.15", "8.8.15", "ended"),
        ("Palo Alto Networks", "PAN-OS", "10.2.0-h3", "10.2", "ended"),
    ):
        found = support.status(thing(vendor, product, version), DAY)
        assert (found.state, found.line) == (state, line), product


@pytest.mark.parametrize(
    "row",
    [
        '{product: nothing, line: "1.0", ends: 2026-01-01, PAGE}',
        "{product: fortios, line: 7.2, ends: 2026-01-01, PAGE}",
        '{product: fortios, line: "7.2", ends: soon, PAGE}',
        '{product: fortios, line: "7.2", ends: 2026-01-01, source: "a blog", checked: 2026-01-02}',
        "{product: fortios, ends: 2026-01-01, PAGE}",
        "{product: cisco-rv, models: [RV340], ends: 2026-01-01, PAGE}",
        '{product: fortios, line: "7.2", ends: 2026-01-01, source: "https://a.co"}',
    ],
)
def test_a_date_without_a_page_or_a_product_is_refused(tmp_path, row):
    row = row.replace("PAGE", 'source: "https://a.example", checked: 2026-01-02')
    path = tmp_path / "support_dates.yaml"
    path.write_text(f"dates:\n  - {row}\n", encoding="utf-8")
    with pytest.raises(SchemaError):
        support_dates.load(path)


# --- The daily copy ------------------------------------------------------------------------------


def catalogue(**lines):
    return {
        "result": [
            {
                "name": name.replace("_", "-"),
                "releases": [{"name": n, "isEol": False, "eolFrom": e, "new": 1} for n, e in rows],
            }
            for name, rows in lines.items()
        ]
    }


def test_a_sync_keeps_what_it_has_when_nothing_changed_or_something_broke(dates):
    asked = []

    def fetch(url, etag):
        asked.append((url, etag))
        return catalogue(
            fortios=[("7.6", "2026-01-01")],
            jenkins=[("2", None), ("2.580", None)],
            unrelated=[("1", None)],
        ), "v1"

    run = support.sync(fetch)
    assert (run.ok, run.records, run.etag) == (True, 2, "v1")
    # The whole catalogue, whatever anyone runs.
    assert asked == [("https://endoflife.date/api/v1/products/full", "")]
    assert [line["line"] for line in Lifecycle.objects.get(product_id="jenkins").lines] == ["2.580"]
    assert support.status(thing("Fortinet", "FortiOS", "7.6.1"), DAY).state == "ended"
    same = support.sync(lambda url, etag: (None, etag))
    assert (same.ok, same.records, same.etag) == (True, 2, "v1")
    for broken in ({"result": []}, {"error": "down"}, [], {"result": [{"nothing": 1}]}):
        assert not support.sync(lambda url, etag, broken=broken: (broken, "")).ok
    assert Lifecycle.objects.count() == 2
    assert SyncRun.objects.filter(source="support", ok=False).count() == 4


# --- With an inventory ---------------------------------------------------------------------------


@pytest.fixture
def forti(member, dates):
    user, org, _ = member(role=Membership.Role.ADMIN)
    verified_scope(org, "192.0.2.0/24")

    def seen(version, when=None):
        run_import(
            org,
            [
                Row(
                    ip="192.0.2.10",
                    port=443,
                    vendor="Fortinet",
                    product="FortiOS",
                    version=version,
                    protocol="ssl-vpn",
                    observed_at=when,
                )
            ],
            source=ImportBatch.Source.ACTIVE,
        )
        return Finding.objects.filter(organization=org, fingerprint_id=end_of_support.KEY).first()

    return user, org, seen


def test_it_opens_says_what_to_do_and_closes_with_a_supported_version(forti, client):
    user, org, seen = forti
    finding = seen("7.2.5")
    assert finding.status == "open"
    assert finding.priority == "planned"
    assert (
        "FortiOS and FortiGate 7.2 stopped getting security fixes on 2026-12-20"
        in (finding.change["text"])
    )
    first = finding.steps.first()
    assert "These lines still get fixes: 7.6, 7.4." in first.detail
    client.force_login(user)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "The service and its version" in page
    # A name without a version proves nothing either way.
    Asset.objects.update(version="")
    end_of_support.refresh(org)
    finding.refresh_from_db()
    assert finding.status == "open"
    seen("7.6.1")
    finding.refresh_from_db()
    assert (finding.status, finding.resolution) == ("resolved", end_of_support.CLOSED)
    assert seen("7.2.5").status == "open"


def test_a_service_that_is_gone_is_not_opened_again_until_someone_sees_it(forti):
    _, org, seen = forti
    finding = seen("7.2.5", timezone.now() - timedelta(days=2))
    now = timezone.now()
    Finding.objects.filter(pk=finding.pk).update(
        status="resolved", resolved_at=now, verified_fixed_at=now, resolution="Verified fixed"
    )
    assert end_of_support.refresh(org) == {}
    finding.refresh_from_db()
    assert finding.status == "resolved"
    assert seen("7.2.5", now + timedelta(minutes=1)).status == "open"


def test_an_attacked_flaw_that_nobody_will_fix_comes_first(forti):
    from remediation.combinations import apply

    _, org, seen = forti
    finding = seen("7.2.5")
    other = Finding.objects.get(organization=org, fingerprint_id="ssl-vpn-gateway")
    other.cves = [{"id": "CVE-2026-1", "kev": True, "active": True, "own": True}]
    other.decision = {**other.decision, "base_priority": "planned", "priority": "planned"}
    other.save()
    apply(org)
    finding.refresh_from_db()
    assert finding.priority == "immediate"
    assert "attacked-and-never-fixed-again" in {
        rule["rule"] for rule in finding.decision["combinations"]
    }


def test_what_an_owner_writes_survives_the_next_import(forti, client):
    user, org, seen = forti
    finding = seen("7.2.5")
    asset = Asset.objects.get()
    client.force_login(user)
    url = reverse("inventory:asset_update", args=[org.slug, asset.pk])
    data = {"criticality": "unknown", "vendor": "Fortinet", "product": "FortiOS"}
    client.post(url, {**data, "version": "7.6.4"})
    finding.refresh_from_db()
    assert finding.status == "resolved"
    seen("7.2.5")
    asset.refresh_from_db()
    assert (asset.version, asset.identity_by_owner) == ("7.6.4", True)
    page = client.get(reverse("inventory:asset", args=[org.slug, asset.pk])).content.decode()
    assert "Does its maker still fix it?" in page
    assert "2030-01-25" in page
    # A date of their own, already over.
    client.post(url, {**data, "version": "7.6.4", "support_ends": "2026-01-01"})
    finding.refresh_from_db()
    assert finding.status == "open"
    assert "the date someone here wrote" in finding.change["text"]
    page = client.get(reverse("inventory:assets", args=[org.slug])).content.decode()
    assert "past the end of support" in page
    # With the three empty, imports fill them again.
    client.post(url, {"criticality": "unknown"})
    seen("7.4.1")
    asset.refresh_from_db()
    assert (asset.version, asset.identity_by_owner, asset.support_ends) == ("7.4.1", False, None)


def test_a_decoy_has_no_such_problem(forti):
    _, org, seen = forti
    seen("7.6.1")
    Asset.objects.update(is_decoy=True, version="7.2.1")
    assert end_of_support.refresh(org) == {}


def test_a_date_that_passes_is_noticed_without_an_import(forti, monkeypatch):
    _, org, seen = forti
    assert seen("7.4.1") is None
    real = support.status
    monkeypatch.setattr(support, "status", lambda asset: real(asset, date(2027, 11, 12)))
    assert end_of_support.refresh(org) == {"opened": 1}
