"""Surface discovery from a verified domain (iteration 7)."""

import json

import pytest
import requests
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory import discovery
from inventory.models import Asset, DiscoveryRun
from orgs.models import Membership
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db

CT = [
    {"name_value": "example.com\nwww.example.com"},
    {"name_value": "*.shop.example.com"},
    {"name_value": "vpn.example.com\nexample.net"},  # other domain: ignored
    {"name_value": "bad name.example.com"},
    "not a dict",
]
DNS = {
    ("example.com", "MX"): ["mx1.mail-provider.example.net"],
    ("example.com", "NS"): ["ns1.example.com"],
    ("example.com", "TXT"): ["v=spf1 -all"],
    ("example.com", "A"): ["192.0.2.10"],
    ("www.example.com", "CNAME"): ["shop-frontend.cdn.example.org"],
    ("www.example.com", "A"): ["198.51.100.7"],
    ("vpn.example.com", "A"): ["192.0.2.20", "10.0.0.5"],
    ("shop.example.com", "AAAA"): ["not-an-ip"],
}


def fake_lookup(name, rdtype):
    return DNS.get((name, rdtype), [])


def fake_rdap(ip):
    if ip.startswith("198.51.100."):
        return {"network": "198.51.100.0/24", "name": "HOSTING-PROVIDER", "handle": "NET-1"}
    return {}


SOURCES = {
    "ct": lambda d: discovery.ct_hostnames(d, fetch=lambda _: CT),
    "lookup": fake_lookup,
    "rdap": fake_rdap,
}


@pytest.fixture
def org_with_domain(member):
    user, org, _ = member()
    domain = verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    verified_scope(org, "192.0.2.0/24")
    return user, org, domain


def test_ct_names_are_normalised_and_limited_to_the_domain():
    names = discovery.ct_hostnames("example.com", fetch=lambda _: CT)
    assert names == {"example.com", "www.example.com", "shop.example.com", "vpn.example.com"}


def test_discovery_confirms_in_scope_assets_and_keeps_the_rest_as_candidates(org_with_domain):
    user, org, domain = org_with_domain
    run = discovery.run_discovery(domain, user=user, **SOURCES)

    def status(kind, identifier):
        return Asset.objects.get(organization=org, kind=kind, identifier=identifier).status

    assert status(Asset.Kind.DOMAIN, "example.com") == Asset.Status.CONFIRMED
    assert status(Asset.Kind.HOSTNAME, "www.example.com") == Asset.Status.CONFIRMED
    assert status(Asset.Kind.EMAIL_DOMAIN, "example.com") == Asset.Status.CONFIRMED
    assert status(Asset.Kind.HOSTNAME, "mx1.mail-provider.example.net") == Asset.Status.CANDIDATE
    assert status(Asset.Kind.IP, "192.0.2.10") == Asset.Status.CONFIRMED
    assert status(Asset.Kind.IP, "198.51.100.7") == Asset.Status.CANDIDATE
    assert not Asset.objects.filter(identifier="10.0.0.5").exists()  # private addresses dropped
    www = Asset.objects.get(identifier="www.example.com")
    assert www.details["cname"] == ["shop-frontend.cdn.example.org"]
    hosting = Asset.objects.get(identifier="198.51.100.7")
    assert hosting.details["rdap"]["name"] == "HOSTING-PROVIDER"
    assert run.candidates >= 2
    assert run.confirmed >= 5
    assert AuditEvent.objects.filter(action="discovery.run").exists()


def test_rerun_updates_instead_of_duplicating(org_with_domain):
    user, org, domain = org_with_domain
    discovery.run_discovery(domain, user=user, **SOURCES)
    first = Asset.objects.filter(organization=org).count()
    discovery.run_discovery(domain, user=user, **SOURCES)
    assert Asset.objects.filter(organization=org).count() == first


def test_verifying_a_candidate_network_promotes_it(org_with_domain):
    user, org, domain = org_with_domain
    discovery.run_discovery(domain, user=user, **SOURCES)
    hosting = Asset.objects.get(identifier="198.51.100.7")
    assert discovery.suggested_scope(hosting) == (Scope.Kind.CIDR, "198.51.100.0/24")
    scope = verified_scope(org, "198.51.100.0/24")
    hosting.refresh_from_db()
    assert hosting.status == Asset.Status.CONFIRMED
    scope.delete()
    hosting.refresh_from_db()
    assert hosting.status == Asset.Status.CANDIDATE


def test_suggested_scopes_stay_within_proof_size_limits(org_with_domain):
    _, org, _ = org_with_domain
    huge = Asset(
        organization=org,
        kind=Asset.Kind.IP,
        identifier="203.0.113.9",
        details={"rdap": {"network": "203.0.0.0/8"}},
    )
    assert discovery.suggested_scope(huge) == (Scope.Kind.CIDR, "203.0.113.9/32")
    host = Asset(organization=org, kind=Asset.Kind.HOSTNAME, identifier="mx1.provider.example.net")
    assert discovery.suggested_scope(host) == (Scope.Kind.DOMAIN, "example.net")


def test_discovery_needs_a_verified_domain(member):
    _, org, _ = member()
    unverified = Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value="example.org")
    network = verified_scope(org, "192.0.2.0/24")
    for scope in (unverified, network):
        with pytest.raises(discovery.DiscoveryError):
            discovery.run_discovery(scope, **SOURCES)
    assert not DiscoveryRun.objects.exists()


def test_certificate_transparency_failure_is_reported(org_with_domain):
    user, _, domain = org_with_domain

    def broken(_):
        raise requests.ConnectionError("down")

    run = discovery.run_discovery(domain, user=user, **{**SOURCES, "ct": broken})
    assert "Certificate transparency unavailable" in run.errors[0]


def test_ct_fetch_limits_size(monkeypatch):
    class Raw:
        def __init__(self, body):
            self.body = body

        def read(self, n, decode_content=True):
            return self.body[:n]

    class Response:
        def __init__(self, body):
            self.raw = Raw(body)

        def raise_for_status(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(
        discovery.requests, "get", lambda *a, **k: Response(json.dumps(CT[:1]).encode())
    )
    assert discovery._fetch_ct("example.com") == CT[:1]
    monkeypatch.setattr(discovery, "CT_MAX_BYTES", 4)
    with pytest.raises(discovery.DiscoveryError):
        discovery._fetch_ct("example.com")


def test_rdap_network_parses_cidr_and_ranges():
    def fetch(url):
        if "bootstrap" in url or url.endswith(".json"):
            return {"services": [[["198.51.100.0/24"], ["https://rdap.example.net/"]]]}
        return {"cidr0_cidrs": [{"v4prefix": "198.51.100.0", "length": 24}], "name": "NET"}

    assert discovery.rdap_network("198.51.100.7", fetch=fetch)["network"] == "198.51.100.0/24"

    def fetch_range(url):
        if url.endswith(".json"):
            return {"services": [[["198.51.100.0/24"], ["https://rdap.example.net/"]]]}
        return {"startAddress": "198.51.100.0", "endAddress": "198.51.100.255", "name": "NET"}

    from django.core.cache import cache

    cache.clear()
    assert discovery.rdap_network("198.51.100.7", fetch=fetch_range)["network"] == "198.51.100.0/24"

    def failing(url):
        raise requests.ConnectionError

    cache.clear()
    assert discovery.rdap_network("198.51.100.7", fetch=failing) == {}


def test_surface_page_and_discover_view(client, org_with_domain, monkeypatch):
    user, org, domain = org_with_domain
    original = discovery.collect
    monkeypatch.setattr(discovery, "collect", lambda value: original(value, **SOURCES))
    client.force_login(user)
    response = client.post(reverse("inventory:discover", args=[org.slug]), {"scope": domain.pk})
    assert response.status_code == 302
    page = client.get(reverse("inventory:surface", args=[org.slug]))
    body = page.content.decode()
    assert "www.example.com" in body
    assert "Verify 198.51.100.0/24" in body
    assert (
        "198.51.100.7"
        not in client.get(reverse("inventory:assets", args=[org.slug])).content.decode()
    )
    dashboard = client.get(reverse("orgs:dashboard", args=[org.slug])).content.decode()
    assert "to verify" in dashboard


def test_viewers_cannot_run_discovery_and_other_orgs_see_nothing(client, org_with_domain, member):
    _, org, domain = org_with_domain
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    response = client.post(reverse("inventory:discover", args=[org.slug]), {"scope": domain.pk})
    assert response.status_code in (403, 404)
    outsider, other, _ = member()
    client.force_login(outsider)
    response = client.post(reverse("inventory:discover", args=[other.slug]), {"scope": domain.pk})
    assert response.status_code == 404
    assert client.get(reverse("inventory:surface", args=[org.slug])).status_code == 404


# --- Review follow-up: TXT (SPF) and CNAME as discovery sources, blocks, auto-discovery -------


def test_spf_names_hosts_providers_and_ranges():
    spf = discovery.parse_spf(
        [
            "google-site-verification=abc",
            "v=spf1 a:mail.example.com mx include:_spf.example.com include:_spf.google.com "
            "ip4:192.0.2.25 ip4:198.51.100.0/24 ip6:2001:db8::/48 exists:%{i}.spf.example.com "
            "redirect=spf.provider.example.net -all",
        ],
        "example.com",
    )
    assert spf["hosts"] == {"mail.example.com", "_spf.example.com"}
    assert spf["providers"] == {"_spf.google.com", "spf.provider.example.net"}
    assert spf["addresses"] == {"192.0.2.25"}
    assert spf["networks"] == {"198.51.100.0/24", "2001:db8::/48"}
    assert discovery.parse_spf(["v=spf1 ip4:not-an-ip a:bad_name! -all"], "example.com") == {
        "hosts": set(),
        "providers": set(),
        "addresses": set(),
        "networks": set(),
    }


def test_txt_and_cname_records_feed_discovery(org_with_domain):
    user, _, domain = org_with_domain
    records = {
        **DNS,
        ("example.com", "TXT"): [
            "v=spf1 a:smtp.example.com include:_spf.google.com "
            "ip4:192.0.2.25 ip4:203.0.113.0/24 -all"
        ],
        ("smtp.example.com", "A"): ["192.0.2.26"],
    }
    run = discovery.run_discovery(
        domain,
        user=user,
        ct=lambda d: discovery.ct_hostnames(d, fetch=lambda _: CT),
        lookup=lambda name, rdtype: records.get((name, rdtype), []),
        rdap=fake_rdap,
    )
    smtp = Asset.objects.get(identifier="smtp.example.com")
    assert smtp.status == Asset.Status.CONFIRMED
    assert smtp.discovered_via == "dns_txt"
    target = Asset.objects.get(identifier="shop-frontend.cdn.example.org")
    assert target.status == Asset.Status.CANDIDATE
    assert target.discovered_via == "dns_cname"
    assert target.details["alias_of"] == ["www.example.com"]
    spf_ip = Asset.objects.get(kind=Asset.Kind.IP, identifier="192.0.2.25")
    assert spf_ip.details["spf"] is True
    assert spf_ip.status == Asset.Status.CONFIRMED
    mail = Asset.objects.get(kind=Asset.Kind.EMAIL_DOMAIN, identifier="example.com")
    assert mail.details["mail_providers"] == ["_spf.google.com"]
    assert mail.details["spf_networks"] == ["203.0.113.0/24"]
    assert not Asset.objects.filter(
        identifier="_spf.google.com"
    ).exists()  # third party: listed only
    assert run.hostnames_found >= 6


def test_address_blocks_group_rdap_and_spf_ranges(org_with_domain):
    user, org, domain = org_with_domain
    records = {**DNS, ("example.com", "TXT"): ["v=spf1 ip4:203.0.113.0/24 ip4:10.0.0.0/8 -all"]}
    discovery.run_discovery(
        domain,
        user=user,
        ct=lambda d: discovery.ct_hostnames(d, fetch=lambda _: CT),
        lookup=lambda name, rdtype: records.get((name, rdtype), []),
        rdap=fake_rdap,
    )
    blocks = {b["network"]: b for b in discovery.address_blocks(org)}
    hosting = blocks["198.51.100.0/24"]
    assert hosting["holder"] == "HOSTING-PROVIDER"
    assert hosting["addresses"] == ["198.51.100.7"]
    assert hosting["suggestion"] == "198.51.100.0/24"
    assert not hosting["verified"]
    assert blocks["203.0.113.0/24"]["sources"] == ["SPF"]
    assert blocks["10.0.0.0/8"]["suggestion"] == ""  # too large for one proof
    verified_scope(org, "198.51.100.0/24")
    assert {b["network"]: b for b in discovery.address_blocks(org)}["198.51.100.0/24"]["verified"]


def test_verifying_a_domain_starts_discovery_once(
    member, monkeypatch, django_capture_on_commit_callbacks
):
    _, org, _ = member()
    original = discovery.collect
    calls = []

    def fake_collect(value, **kwargs):
        calls.append(value)
        return original(value, **SOURCES)

    monkeypatch.setattr(discovery, "collect", fake_collect)
    with django_capture_on_commit_callbacks(execute=True):
        scope = verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    assert calls == ["example.com"]
    assert DiscoveryRun.objects.filter(scope=scope).count() == 1
    with django_capture_on_commit_callbacks(execute=True):
        scope.refresh_verification()  # saved again: no second automatic run
        verified_scope(org, "192.0.2.0/24")  # networks never start discovery
    assert calls == ["example.com"]


def test_weekly_refresh_and_task_edge_cases(org_with_domain, monkeypatch):
    from inventory import tasks

    _, org, domain = org_with_domain
    queued = []
    monkeypatch.setattr(tasks.discover_scope, "delay", lambda pk: queued.append(pk))
    assert tasks.refresh_attack_surface() == 1
    assert queued == [domain.pk]
    assert tasks.discover_scope.run(999_999) == "missing"
    network = Scope.objects.get(organization=org, kind=Scope.Kind.CIDR)
    assert tasks.discover_scope.run(network.pk) == "skipped"
    original = discovery.collect
    monkeypatch.setattr(discovery, "collect", lambda value: original(value, **SOURCES))
    assert "host names" in tasks.discover_scope.run(domain.pk)


def test_dashboard_guides_the_first_five_minutes(client, member, monkeypatch):
    user, org, _ = member()
    client.force_login(user)
    url = reverse("orgs:dashboard", args=[org.slug])
    page = client.get(url).content.decode()
    assert "See your attack surface in three steps" in page
    assert "Add it" in page
    pending = Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value="example.com")
    page = client.get(url).content.decode()
    assert reverse("scopes:detail", args=[org.slug, pending.pk]) in page
    pending.delete()
    domain = verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    assert "Open the attack surface" in client.get(url).content.decode()
    original = discovery.collect
    monkeypatch.setattr(discovery, "collect", lambda value: original(value, **SOURCES))
    discovery.run_discovery(domain)
    assert "three steps" not in client.get(url).content.decode()
    detail = client.get(reverse("scopes:detail", args=[org.slug, domain.pk])).content.decode()
    assert "See the attack surface of example.com" in detail


def test_reconcile_leaves_other_asset_kinds_alone(org_with_domain):
    _, org, _ = org_with_domain
    now = timezone.now()
    repo = Asset.objects.create(
        organization=org,
        kind=Asset.Kind.CODE_REPOSITORY,
        identifier="https://code.example.com/team/app",
        first_seen=now,
        last_seen=now,
    )
    discovery.reconcile(org)
    repo.refresh_from_db()
    assert repo.status == Asset.Status.CONFIRMED


def test_surface_page_shows_blocks_providers_and_roles(client, org_with_domain):
    user, org, domain = org_with_domain
    records = {**DNS, ("example.com", "TXT"): ["v=spf1 include:_spf.google.com -all"]}
    discovery.run_discovery(
        domain,
        user=user,
        ct=lambda d: discovery.ct_hostnames(d, fetch=lambda _: CT),
        lookup=lambda name, rdtype: records.get((name, rdtype), []),
        rdap=fake_rdap,
    )
    client.force_login(user)
    body = client.get(reverse("inventory:surface", args=[org.slug])).content.decode()
    assert "Address blocks" in body
    assert "HOSTING-PROVIDER" in body
    assert "_spf.google.com" in body
    assert "Alias target" in body
    assert "Mail server" in body


def test_discovery_already_running_is_not_started_twice(client, org_with_domain):
    from inventory.models import DiscoveryRun

    user, org, domain = org_with_domain
    client.force_login(user)
    DiscoveryRun.objects.create(organization=org, scope=domain, started_by=user)
    response = client.post(
        reverse("inventory:discover", args=[org.slug]), {"scope": domain.pk}, follow=True
    )
    assert "already running" in response.content.decode()
    assert DiscoveryRun.objects.filter(scope=domain).count() == 1
    assert 'http-equiv="refresh"' in response.content.decode()


def test_a_discovery_started_from_the_page_records_who_started_it(
    client, org_with_domain, monkeypatch
):
    from inventory.models import DiscoveryRun

    user, org, domain = org_with_domain
    original = discovery.collect
    monkeypatch.setattr(discovery, "collect", lambda value: original(value, **SOURCES))
    client.force_login(user)
    client.post(reverse("inventory:discover", args=[org.slug]), {"scope": domain.pk})
    run = DiscoveryRun.objects.get(scope=domain)
    assert run.started_by == user
    assert run.finished_at is not None
    assert run.hostnames_found > 0
