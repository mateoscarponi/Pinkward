"""What a home page says about the software behind it, and the finding when it needs an update."""

from datetime import UTC, datetime

import pytest
from django.urls import reverse

from core import netsafe
from inventory.models import Asset
from orgs.models import Membership
from posture import checks, website
from posture import services as posture
from remediation import web_sites
from remediation.models import Finding
from tests.test_inventory_import import verified_scope
from vulns import support

NOW = datetime(2026, 12, 20, 12, tzinfo=UTC)
WP = (
    '<meta name="generator" content="WordPress {0}" />'
    '<link href="/wp-content/plugins/Contact-Form-7/css/styles.css?ver=5.9">'
    '<script src="/wp-content/plugins/woocommerce/js/a.js"></script>'
)


@pytest.mark.parametrize(
    ("page", "product", "version"),
    [
        (WP.format("6.9.3"), "WordPress", "6.9.3"),
        ("<META content='WordPress 6.4' name='generator'>", "WordPress", "6.4"),
        (
            '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
            '<script src="/wp-includes/js/a.min.js?ver=6.8.2"></script>'
            '<link href="/wp-includes/css/b.css?ver=6.8.2">',
            "WordPress",
            "6.8.2",
        ),
        ('<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>', "WordPress", ""),
        ('<script src="/core/misc/drupal.js?v=10.3.1"></script>', "Drupal", "10.3.1"),
        ('<meta name="Generator" content="Drupal 11 (https://www.drupal.org)">', "Drupal", "11"),
        (
            '<meta name="generator" content="Joomla! - Open Source Content Management">',
            "Joomla",
            "",
        ),
    ],
)
def test_the_page_names_its_software(page, product, version):
    found = website.read(page.encode())
    assert (found["product"], found["version"]) == (product, version)
    assert bool(found["source"]) == bool(version)


def test_plugins_managed_sites_and_ordinary_pages():
    assert website.read(WP.format("6.9.3").encode())["plugins"] == ["contact-form-7", "woocommerce"]
    managed = website.read(b'<img src="https://static.wixstatic.com/media/a.png">')
    assert (managed["product"], managed["managed"]) == ("Wix", True)
    assert website.read(b"<p>We wrote about WordPress 6.4 today.</p>") == {}
    assert website.read(b"\xff\xfe<" + b"<meta " * 50_000) == {}


def test_only_the_home_page_is_asked_for_whole(monkeypatch):
    asked = []
    monkeypatch.setattr(
        netsafe, "https_get", lambda host, path, max_bytes=4096: asked.append((path, max_bytes))
    )
    checks.home_or_file("www.example.com", "/")
    checks.home_or_file("www.example.com", "/.well-known/security.txt")
    assert asked == [("/", website.HOME_BYTES), ("/.well-known/security.txt", 32768)]


# --- The finding ---------------------------------------------------------------------------------


@pytest.fixture
def site(member, monkeypatch, db):
    lines = [
        {"line": "7.2", "ended": False, "latest": "7.2", "latest_on": "2026-12-15"},
        {"line": "6.9", "ended": False, "latest": "6.9.12", "latest_on": "2026-11-18"},
        {"line": "4.0", "ended": True, "ends": "2022-12-01"},
    ]
    shipped = {
        "taken_on": "2026-12-20",
        "products": {"wordpress": {"name": "wordpress", "lines": lines}},
    }
    monkeypatch.setattr(support, "_snapshot", lambda: shipped)
    monkeypatch.setattr(web_sites.timezone, "now", lambda: NOW)
    user, org, _ = member(role=Membership.Role.ADMIN)
    scope = verified_scope(org, "example.com", kind="domain")
    asset = Asset.objects.create(
        organization=org,
        scope=scope,
        kind=Asset.Kind.HOSTNAME,
        identifier="www.example.com",
        details={"a": ["192.0.2.7"]},
        first_seen=NOW,
        last_seen=NOW,
    )

    def shows(page, status=200):
        def fetch(host, path):
            return netsafe.FetchResult(status, page.encode(), False, "192.0.2.7", {})

        def probe(host):
            raise netsafe.FetchError("no TLS here")

        posture.run(org, fetch=fetch, probe=probe, lookup=lambda name, kind: [], now=NOW)
        asset.refresh_from_db()
        return Finding.objects.filter(asset=asset, fingerprint_id=web_sites.KEY).first()

    return user, org, asset, shows


def test_an_old_release_opens_and_the_new_one_closes_with_proof(site, client):
    user, org, asset, shows = site
    finding = shows(WP.format("6.9.3"))
    assert finding.status == "open"
    assert "6.9.12 came out on 2026-11-18" in finding.change["text"]
    client.force_login(user)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "6.9.12 came out on 2026-11-18" in page
    page = client.get(reverse("inventory:asset", args=[org.slug, asset.pk])).content.decode()
    assert "contact-form-7" in page
    # Said to be fixed, but the page still shows the old one.
    Finding.objects.filter(pk=finding.pk).update(status="mitigated")
    assert shows(WP.format("6.9.3")).status == "open"
    # Hiding the number, or an error page, proves nothing.
    assert shows('<link href="/wp-includes/a.css">').status == "open"
    assert shows("Down for maintenance", status=503).status == "open"
    fixed = shows(WP.format("6.9.12"))
    assert (fixed.status, fixed.resolution) == ("resolved", web_sites.CLOSED)
    assert fixed.verified_fixed_at


@pytest.mark.parametrize(
    ("version", "opens"),
    [("7.2", False), ("7.1.1", False), ("4.0.38", True), ("6.9", True)],
)
def test_the_newest_the_unknown_and_the_ended(site, version, opens):
    *_, shows = site
    assert bool(shows(WP.format(version))) is opens


def test_a_release_of_this_week_is_not_a_problem_yet(site, monkeypatch):
    *_, shows = site
    monkeypatch.setattr(web_sites.timezone, "now", lambda: datetime(2026, 11, 25, tzinfo=UTC))
    assert shows(WP.format("6.9.11")) is None


def test_what_the_owner_wrote_is_not_replaced(site, client):
    user, org, asset, shows = site
    client.force_login(user)
    data = {"criticality": "unknown", "vendor": "WordPress", "product": "WordPress"}
    client.post(
        reverse("inventory:asset_update", args=[org.slug, asset.pk]), {**data, "version": "7.2"}
    )
    assert shows(WP.format("6.9.3")) is None
    assert (asset.version, asset.details["web"]["version"]) == ("7.2", "6.9.3")


def test_a_managed_site_has_nothing_to_update(site, client):
    user, org, asset, shows = site
    assert shows('<script src="https://cdn.shopify.com/s/files/a.js"></script>') is None
    client.force_login(user)
    page = client.get(reverse("inventory:asset", args=[org.slug, asset.pk])).content.decode()
    assert "which updates the software for its customers" in page
