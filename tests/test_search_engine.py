"""The search-engine connector: Shodan, asked only about verified scopes (ADR 0009).

Every test uses recorded answers (``intel/recordings/shodan``); none reaches the network.
"""

import socket
from datetime import date, timedelta

import pytest
import requests
from django.conf import settings
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from intel import recordings, search
from intel.connectors import shodan
from intel.connectors.base import ConnectorError, OutOfScope, authorize
from intel.models import SearchEngineLookup, SearchEngineRun
from intel.tasks import refresh_search_engine
from inventory.importers import Row
from inventory.models import Asset
from inventory.services import run_import
from orgs.models import Membership
from remediation.models import Finding
from scopes.models import Scope
from tests.test_inventory_import import verified_scope
from vulns.models import KevEntry

pytestmark = pytest.mark.django_db
KEY = "test-key-never-stored-0123456789"


class Recorded:
    """A fetch that answers from the recordings and remembers every path it was asked."""

    def __init__(self):
        self.paths = []

    def __call__(self, path, *, key):
        assert key == KEY
        self.paths.append(path)
        return recordings.shodan(path)


@pytest.fixture
def org(member):
    user, org, _ = member(role=Membership.Role.ANALYST)
    org.user = user
    org.network = verified_scope(org, "192.0.2.0/24")
    KevEntry.objects.create(
        cve_id="CVE-2024-21762",
        vendor_project="Fortinet",
        product="FortiOS",
        vulnerability_name="Fortinet FortiOS Out-of-Bound Write Vulnerability",
        date_added=date(2024, 2, 9),
    )
    # The organization's own inventory already lists the VPN and Redis.
    run_import(
        org,
        [
            Row(ip="192.0.2.10", port=443, protocol="ssl-vpn", vendor="Fortinet"),
            Row(ip="192.0.2.21", port=6379, protocol="redis"),
        ],
        source="inventory",
    )
    return org


@pytest.fixture
def engine():
    fetch = Recorded()
    return shodan.ShodanConnector(api_key=KEY, fetch=fetch), fetch


def go(org, connector, **kwargs):
    return search.run(org, connector=connector, sleep=lambda seconds: None, **kwargs)


# --- Off without a key ---------------------------------------------------------------------------


def test_without_a_key_the_connector_is_off_and_nothing_breaks(client, org):
    connector = shodan.ShodanConnector(api_key="")
    assert not connector.enabled
    assert search.run(org, connector=connector) is None
    assert not SearchEngineRun.objects.exists()
    with pytest.raises(ConnectorError, match="SHODAN_API_KEY"):
        connector.lookup(authorize(org, "192.0.2.10"))
    client.force_login(org.user)
    page = client.get(reverse("inventory:imports", args=[org.slug])).content.decode()
    assert "The Shodan connector is off: no API key is set" in page
    assert "Query now" not in page
    # Optional: the check of a whole network answers the same question without it (ADR 0011).
    assert "It is optional" in page
    assert reverse("networks:list", args=[org.slug]) in page
    assert "message-warning" not in page
    response = client.post(reverse("intel:search_run", args=[org.slug]), follow=True)
    assert "SHODAN_API_KEY" in response.content.decode()
    assert refresh_search_engine()["off"] >= 1


# --- Only verified scopes are ever asked about ----------------------------------------------------


def test_an_address_outside_the_verified_scopes_is_never_asked_about(org, engine):
    connector, fetch = engine
    with pytest.raises(OutOfScope):
        authorize(org, "203.0.113.9")
    with pytest.raises(OutOfScope):
        authorize(org, "not-an-address")
    # A candidate address discovery found (a provider behind an alias) is not asked about either.
    now = timezone.now()
    Asset.objects.create(
        organization=org,
        kind=Asset.Kind.IP,
        identifier="203.0.113.40",
        status=Asset.Status.CANDIDATE,
        details={"hostnames": ["saltmarsh.statuspage.example.net"]},
        first_seen=now,
        last_seen=now,
    )
    go(org, connector)
    asked = {path.rsplit("/", 1)[1] for path in fetch.paths}
    assert asked
    assert "203.0.113.9" not in asked
    assert "203.0.113.40" not in asked
    assert all(address.startswith("192.0.2.") for address in asked)
    assert not SearchEngineLookup.objects.filter(address__startswith="203.0.113.").exists()


def test_an_address_a_verified_domain_points_to_may_be_asked_about(org):
    domain = verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    now = timezone.now()
    Asset.objects.create(
        organization=org,
        kind=Asset.Kind.IP,
        identifier="198.51.100.7",
        status=Asset.Status.CANDIDATE,
        details={"hostnames": ["shop.example.com"]},
        first_seen=now,
        last_seen=now,
    )
    target = authorize(org, "198.51.100.7")
    assert target.scope_id == domain.pk
    assert "shop.example.com" in target.reason
    inside = authorize(org, "192.0.2.77")
    assert inside.reason == "inside the verified network 192.0.2.0/24"


# --- Recorded answers become import rows ----------------------------------------------------------


def test_answers_become_import_rows_and_old_services_are_left_out(engine):
    now = timezone.now()
    rows = shodan.normalize(recordings.shodan("/shodan/host/192.0.2.10"), now=now, max_age_days=90)
    assert [(r.port, r.protocol, r.product) for r in rows] == [
        (443, "https", "FortiGate SSL VPN"),
        (8443, "https", "Jenkins"),  # "https-simple-new" is still HTTPS
    ]
    vpn = rows[0]
    assert vpn.cves == ("CVE-2024-21762",)
    assert vpn.hostname == "vpn.example.com"
    assert vpn.country == "ZZ"
    assert "\r" not in vpn.banner
    assert len(vpn.banner) <= 256
    shop = shodan.normalize(
        recordings.shodan("/shodan/host/198.51.100.7"),
        now=now,
        max_age_days=90,
        prefer=lambda name: name == "www.example.com",
    )
    assert [r.port for r in shop] == [443]  # the FTP banner from January 2025 is too old
    assert shop[0].hostname == "www.example.com"
    assert shodan.normalize(None, now=now, max_age_days=90) == []
    assert (
        shodan.normalize(
            {"data": [{"port": "x"}, "junk", {"port": 70000}]}, now=now, max_age_days=9
        )
        == []
    )


class _Response:
    def __init__(self, status, body=b"{}"):
        self.status_code, self._body = status, body
        self.raw = self

    def read(self, size, decode_content=True):
        return self._body[:size]

    def close(self):
        pass


def test_the_http_client_never_leaks_the_key(monkeypatch):
    calls = []

    def fake_get(url, params, **kwargs):
        calls.append((url, params))
        return _Response(404)

    monkeypatch.setattr(shodan.requests, "get", fake_get)
    assert shodan._get("/shodan/host/192.0.2.1", key=KEY) is None
    assert calls[0][0] == "https://api.shodan.io/shodan/host/192.0.2.1"
    assert calls[0][1] == {"key": KEY}

    monkeypatch.setattr(shodan.requests, "get", lambda *a, **k: _Response(401))
    with pytest.raises(ConnectorError, match="HTTP 401") as error:
        shodan._get("/shodan/host/192.0.2.1", key=KEY)
    assert KEY not in str(error.value)

    def unreachable(url, params, **kwargs):
        raise requests.ConnectionError(f"failed {url}?key={params['key']}")

    monkeypatch.setattr(shodan.requests, "get", unreachable)
    with pytest.raises(ConnectorError) as error:
        shodan._get("/shodan/host/192.0.2.1", key=KEY)
    assert KEY not in str(error.value)

    monkeypatch.setattr(shodan.requests, "get", lambda *a, **k: _Response(200, b"not json"))
    with pytest.raises(ConnectorError, match="not JSON"):
        shodan._get("/shodan/host/192.0.2.1", key=KEY)
    big = b"[" + b"0," * shodan.MAX_BYTES + b"0]"
    monkeypatch.setattr(shodan.requests, "get", lambda *a, **k: _Response(200, big))
    with pytest.raises(ConnectorError, match="too large"):
        shodan._get("/shodan/host/192.0.2.1", key=KEY)


# --- A run -------------------------------------------------------------------------------------


def test_a_run_imports_what_is_in_scope_and_marks_what_nobody_else_knew(org, engine):
    connector, _fetch = engine
    result = go(org, connector)
    assert result.lookups == settings.SEARCH_ENGINE_MAX_LOOKUPS or result.lookups == result.targets
    assert result.batch.source == "shodan"
    assert result.accepted == 4  # VPN, Jenkins, Redis, Elasticsearch
    assert result.not_in_inventory == 2
    marked = Finding.objects.filter(organization=org, fingerprint_id="change:not-in-inventory")
    assert sorted(f.asset.endpoint for f in marked) == [
        "192.0.2.10:8443/tcp",
        "192.0.2.21:9200/tcp",
    ]
    jenkins = marked.get(asset__port=8443)
    assert jenkins.title == "Not in your inventory"
    assert (
        "Shodan sees 192.0.2.10:8443/tcp (Jenkins), and no other source does."
        in jenkins.change["text"]
    )
    assert jenkins.steps.count() == 3
    assert jenkins.change["source"] == "the search-engine connector"
    # The services themselves are classified and prioritised like any import, chains included.
    panel = Finding.objects.get(
        organization=org, asset__port=8443, fingerprint_id="web-admin-panel"
    )
    assert panel.priority == "immediate"
    assert [c["rule"] for c in panel.decision["combinations"]] == [
        "admin-panel-with-exploited-flaw",
        "unlisted-service-with-known-risk",  # nobody listed the panel's service (ADR 0011)
    ]
    jenkins.refresh_from_db()
    chain = jenkins.decision["combinations"][0]
    assert chain["rule"] == "unlisted-service-with-known-risk"
    assert chain["raised"]
    elastic = Finding.objects.get(
        organization=org, asset__port=9200, fingerprint_id="elasticsearch"
    )
    assert elastic.priority in ("urgent", "immediate")
    lookup = SearchEngineLookup.objects.get(organization=org, address="192.0.2.10")
    assert (lookup.status, lookup.services) == ("found", 2)
    assert "inside the verified network" in lookup.reason
    assert AuditEvent.objects.filter(action="search_engine.run", organization=org).exists()


def test_answers_are_reused_until_they_expire_and_runs_are_limited(org, engine, settings):
    connector, fetch = engine
    settings.SEARCH_ENGINE_MAX_LOOKUPS = 3
    first = go(org, connector)
    assert first.lookups == 3
    asked = len(fetch.paths)
    second = go(org, connector)
    assert second.cached == 3
    assert second.lookups == 3  # the next three addresses
    assert len(fetch.paths) == asked + 3
    SearchEngineLookup.objects.update(expires_at=timezone.now() - timedelta(minutes=1))
    third = go(org, connector)
    assert third.cached == 0
    assert fetch.paths[-3:] == fetch.paths[:3]  # asked again, known addresses first


def test_requests_are_paced_and_errors_retried_sooner(org, settings):
    settings.SEARCH_ENGINE_MAX_LOOKUPS = 2
    pauses = []

    def failing(path, *, key):
        raise ConnectorError("Shodan answered HTTP 503.")

    connector = shodan.ShodanConnector(api_key=KEY, fetch=failing)
    result = search.run(org, connector=connector, sleep=pauses.append)
    assert pauses == [1.0, 1.0]
    assert len(result.errors) == 2
    assert "HTTP 503" in result.errors[0]
    lookup = SearchEngineLookup.objects.first()
    assert lookup.status == "error"
    assert lookup.expires_at <= timezone.now() + timedelta(hours=1)


def test_another_source_seeing_the_service_closes_not_in_inventory(org, engine):
    connector, _ = engine
    go(org, connector)
    run_import(org, [Row(ip="192.0.2.10", port=8443, product="Jenkins")], source="inventory")
    jenkins = Finding.objects.get(
        organization=org, asset__port=8443, fingerprint_id="change:not-in-inventory"
    )
    assert jenkins.status == Finding.Status.RESOLVED
    assert jenkins.resolution == "Now known to another source (inventory)."
    still = Finding.objects.get(
        organization=org, asset__port=9200, fingerprint_id="change:not-in-inventory"
    )
    assert still.status == Finding.Status.OPEN
    go(org, connector)  # seen again by the engine only: no second finding
    assert Finding.objects.filter(fingerprint_id="change:not-in-inventory").count() == 2


# --- Schedule, page and training data -------------------------------------------------------------


def test_the_connector_runs_every_day():
    entry = next(
        e
        for e in settings.CELERY_BEAT_SCHEDULE.values()
        if e["task"] == "intel.refresh_search_engine"
    )
    assert entry["schedule"] == 24 * 60 * 60


def test_the_page_shows_the_last_query_and_starts_one(client, org, member, monkeypatch, settings):
    settings.SHODAN_API_KEY = KEY
    monkeypatch.setattr(shodan, "_get", Recorded())
    monkeypatch.setattr(settings, "SEARCH_ENGINE_PACE_SECONDS", 0)
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    page = client.get(reverse("inventory:imports", args=[org.slug])).content.decode()
    assert "never yet; it runs every day" in page
    assert "Query now" not in page
    assert client.post(reverse("intel:search_run", args=[org.slug])).status_code == 403
    client.force_login(org.user)
    client.post(reverse("intel:search_run", args=[org.slug]))
    run = SearchEngineRun.objects.get()
    assert (run.trigger, run.started_by) == ("manual", org.user)
    page = client.get(reverse("inventory:imports", args=[org.slug])).content.decode()
    assert f"{run.finished_at:%Y-%m-%d}" in page
    assert "2 not in your inventory" in page
    assert KEY not in page


def test_training_organizations_use_recordings_without_a_key_or_a_request(make_user, monkeypatch):
    from django.core.management import call_command

    from orgs.models import Organization

    def offline(*args, **kwargs):
        raise AssertionError("a training organization reached the network")

    for name in ("connect", "connect_ex", "sendto", "send"):
        monkeypatch.setattr(socket.socket, name, offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    monkeypatch.setattr(socket, "create_connection", offline)
    make_user(username="trainer")
    call_command("load_training_data", username="trainer")
    training = Organization.objects.get(slug="saltmarsh-logistics-training")
    assert search.status(training)["recorded"] is True
    result = search.run(training)
    assert result is not None
    assert result.accepted >= 3
    assert result.not_in_inventory == 2  # Jenkins next to the VPN, Elasticsearch next to Redis
    assert SearchEngineLookup.objects.filter(organization=training).exists()


def test_recordings_belong_to_one_training_scenario():
    path = "/shodan/host/192.0.2.10"
    assert recordings.shodan(path, "logistics")["ports"] == [443, 8443]
    assert recordings.shodan(path, "") is None  # another training organization: nothing seen
    assert recordings.shodan("/shodan/host/not-an-ip") is None
    assert recordings.shodan("/api-info") is None
