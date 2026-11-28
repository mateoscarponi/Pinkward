"""Surface discovery from a verified domain (iteration 7)."""

import json

import pytest
import requests
from django.urls import reverse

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
