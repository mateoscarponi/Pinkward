"""Who can move the domain or announce the networks: lock, name servers and route permissions."""

import io
from datetime import UTC, datetime, timedelta

import pytest
import requests
from django.contrib.auth import get_user_model
from django.urls import reverse
from django.utils import timezone

from networks import routes, services, sources
from networks.models import NetworkCandidate, NetworkRoute
from notices import contacts
from orgs.models import Membership, Organization
from packages.lists import ListError
from posture import checks
from scopes.models import Scope

NOW = datetime(2026, 12, 20, tzinfo=UTC)
D = "example.com"


def lookup_from(records):
    return lambda name, rdtype: records.get((name, rdtype), checks.NXDOMAIN)


# --- The lock ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("domain", "statuses", "status", "words"),
    [
        (D, ["client transfer prohibited"], checks.PASS, "locked"),
        (D, ["active", "server transfer prohibited"], checks.PASS, "locked"),
        (D, ["locked"], checks.PASS, "locked"),
        (D, ["active"], checks.WARN, "not locked"),
        (D, [], checks.INFO, "Not known"),
        ("example.uk", ["active"], checks.INFO, "Not known"),
        (D, ["client hold", "client transfer prohibited"], checks.FAIL, "on hold"),
        (D, ["pending delete", "redemption period"], checks.FAIL, "released"),
        (D, ["pending transfer"], checks.WARN, "under way"),
    ],
)
def test_the_lock_of_a_domain(domain, statuses, status, words):
    result = checks.check_domain_lock(domain, lambda name: {"domain": name, "statuses": statuses})
    assert result.status == status
    assert words in result.summary
    assert result.fix or status == checks.PASS


def test_a_registry_without_an_answer_is_never_a_lock():
    def broken(name):
        raise requests.ConnectionError("down")

    assert checks.check_domain_lock(D, lambda name: None).status == checks.INFO
    assert checks.check_domain_lock(D, broken).status == checks.ERROR


def test_the_registry_is_asked_once_for_both_checks():
    asked = []

    def dates(name):
        asked.append(name)
        ends = NOW + timedelta(days=300)
        return {"domain": name, "expiration": ends, "statuses": ["client transfer prohibited"]}

    results = checks.run_domain_checks(
        D, lookup=lambda name, rdtype: [], fetch=lambda *a: None, dates=dates, now=NOW
    )
    found = {result.check.id: result.status for result in results}
    assert (found["domain_expiry"], found["domain_lock"]) == (checks.PASS, checks.PASS)
    assert asked == [D]


def test_states_are_read_from_the_registry_record():
    def fetch(url):
        if "iana" in url:
            return {"services": [[["com"], ["https://rdap.test/"]]]}
        return {"status": ["Client Transfer Prohibited", 7]}

    assert contacts.domain_dates(D, fetch=fetch)["statuses"] == ["client transfer prohibited", "7"]


# --- The name servers --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("servers", "status", "words"),
    [
        (["ns1.a.example.net", "ns2.a.example.net"], checks.INFO, "under example.net"),
        (["ns1.example.net", "ns1.example.org"], checks.PASS, "2 different"),
        (["ns1.example.net"], checks.WARN, "single name server"),
        ([], checks.INFO, "inside another domain"),
    ],
)
def test_who_answers_for_the_domain(servers, status, words):
    records = {(server, "A"): ["203.0.113.53"] for server in servers}
    result = checks.check_name_servers(D, lookup_from({**records, (D, "NS"): servers}))
    assert result.status == status
    assert words in result.summary


def test_a_name_server_that_does_not_exist():
    records = {
        (D, "NS"): ["ns1.example.net", "ns2.gone.example.org"],
        ("ns1.example.net", "A"): ["203.0.113.53"],
    }
    result = checks.check_name_servers(D, lookup_from(records))
    assert result.status == checks.FAIL
    assert "Nobody seems to own example.org" in result.summary
    owned = {**records, ("example.org", "SOA"): ["ns.example.org"]}
    result = checks.check_name_servers(D, lookup_from(owned))
    assert result.status == checks.FAIL
    assert "Nobody" not in result.summary


def test_a_silent_name_server_is_not_called_missing():
    def lookup(name, rdtype):
        if rdtype == "NS":
            return ["ns1.example.net", "ns2.example.net"]
        raise checks.NoDnsAnswer(name)

    result = checks._asked("name_servers", checks.check_name_servers, D, lookup)
    assert result.status == checks.ERROR


# --- Several networks announcing one block -----------------------------------------------------


def test_every_network_that_announces_a_block_is_kept():
    records = [
        "64500 | 192.0.2.0/24 | ZZ | arin |",
        "64501 64500 | 192.0.2.0/24 | ZZ | arin |",
        "64502 | 192.0.0.0/16 | ZZ | arin |",
    ]
    route = sources.parse_routing(records)
    assert route == {"asn": 64500, "asns": [64500, 64501], "prefix": "192.0.2.0/24"}


def test_a_second_origin_of_a_shared_provider_marks_the_block_as_shared():
    data = services.get_data()
    provider = next(provider for provider in data.providers if provider.asns)
    shared = sorted(provider.asns)[0]
    assert services.shared_provider(data, [64500, shared], ()) == provider
    assert services.shared_provider(data, [64500], ()) is None


# --- Route authorizations ----------------------------------------------------------------------


def csv(*rows):
    lines = [f"AS64511,198.18.{n}.0/24,24,{name},1" for n, name in enumerate(routes.REGISTRIES)]
    text = "\n".join(["ASN,IP Prefix,Max Length,Trust Anchor,Expires", *rows, *lines])
    return io.BytesIO(text.encode())


@pytest.fixture(autouse=True)
def short_list(monkeypatch):
    monkeypatch.setattr(routes, "MIN_ROWS", 5)


@pytest.mark.parametrize(
    ("rows", "origins", "state"),
    [
        (["AS64500,192.0.2.0/24,24,ripe,1"], [64500], "valid"),
        (["AS64500,192.0.0.0/16,24,ripe,1"], [64500], "valid"),
        (["AS64500,192.0.0.0/16,16,ripe,1"], [64500], "invalid"),
        (["AS64501,192.0.2.0/24,24,ripe,1"], [64500], "invalid"),
        (["AS64500,192.0.2.0/24,24,ripe,1"], [64500, 64666], "invalid"),
        (["AS0,192.0.2.0/24,24,ripe,1"], [64500], "invalid"),
        (["AS64500,192.0.2.0/25,25,ripe,1"], [64500], "not_found"),
        ([], [], "unknown"),
    ],
)
def test_the_states_of_a_route(rows, origins, state):
    found = routes.read_list(csv(*rows), ["192.0.2.0/24"])
    assert routes.state_of("192.0.2.0/24", origins, found.get("192.0.2.0/24", [])) == state


def test_ipv6_blocks_are_found_in_the_list():
    found = routes.read_list(csv("AS64500,2001:db8::/32,48,ripe,1"), ["2001:db8:5a17::/48"])
    assert found["2001:db8:5a17::/48"][0]["asn"] == 64500


def test_an_incomplete_or_strange_list_is_refused(monkeypatch):
    with pytest.raises(ListError, match="format"):
        routes.read_list(io.BytesIO(b"<html>"), ["192.0.2.0/24"])
    text = csv().getvalue().replace(b"arin", b"ripe")
    with pytest.raises(ListError, match="complete"):
        routes.read_list(io.BytesIO(text), ["192.0.2.0/24"])
    monkeypatch.setattr(routes, "MIN_ROWS", 500)
    with pytest.raises(ListError, match="complete"):
        routes.read_list(csv(), ["192.0.2.0/24"])


@pytest.fixture
def org(db):
    org = Organization.objects.create(name="Acme", slug="acme")
    until = timezone.now() + timedelta(days=30)
    for value in ("192.0.2.0/24", "198.51.100.0/24"):
        Scope.objects.create(
            organization=org, kind=Scope.Kind.CIDR, value=value, verified_until=until
        )
    user = get_user_model().objects.create_user("ana", password="x")
    Membership.objects.create(user=user, organization=org, role=Membership.Role.VIEWER)
    return org


def routing(ip):
    if ip.startswith("198"):
        raise OSError("no DNS")
    return {"asn": 64500, "asns": [64500, 64501], "prefix": "192.0.2.0/24"}


def test_the_daily_look_fetches_one_whole_list(org, settings):
    asked = []

    def fetch(url):
        asked.append(url)
        return csv("AS64500,192.0.2.0/24,24,ripe,1", "AS64501,192.0.2.0/24,24,ripe,1")

    assert routes.refresh(fetch=fetch, routing=routing) == 0  # off until an operator turns it on
    settings.ROUTE_AUTHORIZATIONS_URL = "https://list.example.org/all.csv"
    assert routes.refresh(fetch=fetch, routing=routing) == 1
    assert asked == ["https://list.example.org/all.csv"]
    route = NetworkRoute.objects.get()
    assert (route.state, route.origins) == ("valid", [64500, 64501])

    def broken(url):
        raise requests.ConnectionError

    assert routes.refresh(fetch=broken, routing=routing) == 0
    assert NetworkRoute.objects.get().state == "valid"  # what was known stays
    Scope.objects.update(verified_until=timezone.now() - timedelta(days=1))
    asked.clear()
    assert routes.refresh(fetch=fetch, routing=routing) == 0
    assert asked == []  # nobody has a verified network: nothing is fetched
    assert routes.visible(org) == []


def test_the_page_says_what_is_known(client, org, settings):
    client.force_login(get_user_model().objects.get(username="ana"))
    url = reverse("networks:list", args=[org.slug])
    assert "has not turned on the public list" in client.get(url).content.decode()
    settings.ROUTE_AUTHORIZATIONS_URL = "https://list.example.org/all.csv"
    assert "looked at once a day" in client.get(url).content.decode()
    scope = org.scopes.get(value="192.0.2.0/24")
    routes.store([(scope, routing("192.0.2.0"))], {})
    page = client.get(url).content.decode()
    assert "No authorization" in page
    assert "AS64501" in page
    assert "make sure you know them all" in page
    NetworkRoute.objects.update(checked_at=timezone.now() - timedelta(days=8))
    page = client.get(url).content.decode()
    assert "No authorization" not in page
    assert "Not known" in page


def test_the_list_of_networks_shows_every_origin(client, org):
    now = timezone.now()
    NetworkCandidate.objects.create(
        organization=org,
        network="203.0.113.0/24",
        origin_asn=64500,
        origin_asns=[64500, 64501],
        first_seen=now,
        last_seen=now,
    )
    client.force_login(get_user_model().objects.get(username="ana"))
    assert "also AS64501" in client.get(reverse("networks:list", args=[org.slug])).content.decode()
