"""Find my networks (ADR 0011): sources, the search, the ownership proof, the pages and the
training scenario. Every answer is recorded or faked: nothing leaves the computer."""

import io
import ipaddress
from datetime import timedelta

import pytest
import requests
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory.models import Asset
from knowledge import networks as network_data
from knowledge.schema import SchemaError
from networks import services, sources, tasks, training
from networks.models import NetworkCandidate, NetworkSearch
from orgs.models import Membership
from scopes import verification
from scopes.models import OwnershipProof, Scope
from tests.test_inventory_import import verified_scope

# --- A small world of public records -----------------------------------------------------------


class World:
    """Registry blocks, routes, AS names, announcements and DNS records for one test."""

    def __init__(self, blocks=None, routes=None, names=None, announced=None, dns=None):
        self.blocks = dict(blocks or {})
        self.routes = dict(routes or {})
        self.names = dict(names or {})
        self.announcements = dict(announced or {})
        self.records = dict(dns or {})
        self.asked = []
        self.fail = {}

    @staticmethod
    def _longest(ip, table):
        address = ipaddress.ip_address(ip)
        best = None
        for value in table:
            network = ipaddress.ip_network(value)
            inside = network.version == address.version and address in network
            if inside and (best is None or network.prefixlen > best.prefixlen):
                best = network
        return str(best) if best else ""

    def _maybe_fail(self, what, key):
        error = self.fail.get((what, key)) or self.fail.get(what)
        if error is not None:
            raise error

    def registry(self, ip):
        self.asked.append(("registry", ip))
        self._maybe_fail("registry", ip)
        block = self._longest(ip, self.blocks)
        return {"network": block, **self.blocks[block]} if block else {}

    def routing(self, ip):
        self.asked.append(("routing", ip))
        self._maybe_fail("routing", ip)
        block = self._longest(ip, self.routes)
        return {"asn": self.routes[block], "prefix": block} if block else {}

    def as_name(self, asn):
        self.asked.append(("as_name", asn))
        return self.names.get(asn, "")

    def announced(self, asn):
        self.asked.append(("announced", asn))
        self._maybe_fail("announced", asn)
        return list(self.announcements.get(asn, []))

    def dns(self, name, rdtype):
        self.asked.append(("dns", name, rdtype))
        self._maybe_fail("dns", name)
        return list(self.records.get((name, rdtype), []))

    def sources(self):
        return sources.Sources(
            registry=self.registry,
            routing=self.routing,
            as_name=self.as_name,
            announced=self.announced,
            dns=self.dns,
        )

    def asked_about(self, what):
        return [item[1] for item in self.asked if item[0] == what]


def ptr(ip):
    return ipaddress.ip_address(ip).reverse_pointer


ACME = {
    "registrant": "Acme Freight Ltd",
    "registrant_handle": "ORG-AF1-TEST",
    "rdap": "https://rdap.example.org/",
}


def acme_world():
    """Acme Freight: its web block 203.0.113.0/24 is registered to it and its reverse names point
    to its verified domain example.net. 192.0.2.0/24 belongs to a cloud provider."""
    return World(
        blocks={
            "198.51.100.0/24": {"name": "ACME-OFFICE", "handle": "NET-1", **ACME},
            "203.0.113.0/24": {"name": "ACME-WEB", "handle": "NET-2", **ACME},
            "192.0.2.0/24": {
                "name": "AMAZON-NET",
                "handle": "NET-9",
                "registrant": "Amazon Data Services",
                "registrant_handle": "ORG-AMZ",
                "rdap": "https://rdap.example.org/",
            },
            "2001:db8::/32": {"name": "BIG-V6", "handle": "NET6-1", **ACME},
            "2001:db8:ac::/48": {"name": "ACME-V6", "handle": "NET6-2", **ACME},
        },
        routes={
            "198.51.100.0/24": 64501,
            "203.0.113.0/24": 64501,
            "192.0.2.0/24": 16509,
            "2001:db8::/32": 64502,
        },
        names={
            64501: "ACME-AS - Acme Freight Ltd, ZZ",
            16509: "AMAZON-02 - Amazon.com, Inc., US",
            64502: "TRANSIT-AS - Example Transit, ZZ",
        },
        announced={64501: ["203.0.113.0/24", "198.51.100.0/24", "2001:db8:ac::/48"]},
        dns={
            (ptr("203.0.113.10"), "PTR"): ["www.example.net."],
            ("www.example.net", "A"): ["203.0.113.10"],
            (ptr("203.0.113.20"), "PTR"): ["mail.example.net"],
            ("mail.example.net", "A"): ["203.0.113.20"],
        },
    )


def ip_asset(org, address, *hostnames):
    return Asset.objects.create(
        organization=org,
        kind=Asset.Kind.IP,
        identifier=address,
        status=Asset.Status.CANDIDATE,
        details={"sources": ["dns"], "hostnames": list(hostnames)},
        first_seen=timezone.now(),
        last_seen=timezone.now(),
    )


@pytest.fixture
def acme(member):
    user, org, _ = member(role=Membership.Role.ADMIN, name="Acme Freight")
    verified_scope(org, "example.net", kind=Scope.Kind.DOMAIN)
    verified_scope(org, "198.51.100.0/24")
    ip_asset(org, "198.51.100.7")
    ip_asset(org, "203.0.113.10", "www.example.net")
    ip_asset(org, "203.0.113.20", "mail.example.net")
    ip_asset(org, "192.0.2.50", "shop.example.net")
    ip_asset(org, "2001:db8::5", "v6.example.net")
    ip_asset(org, "203.0.113.99", "other.example.org")  # a name nobody verified
    ip_asset(org, "192.0.2.99")  # an address no verified name points to
    org.user = user
    return org


@pytest.fixture
def world(monkeypatch):
    the_world = acme_world()
    monkeypatch.setattr(services, "sources_for", lambda organization: the_world.sources())
    return the_world


@pytest.fixture
def logistics(make_user):
    """The full training scenario, with its history: network search and network check included."""
    user = make_user(username="trainer")
    call_command(
        "load_training_data",
        username=user.username,
        scenario="logistics",
        history=True,
        stdout=io.StringIO(),
    )
    organization = Membership.objects.get(user=user).organization
    return organization, user


# --- Knowledge: shared providers -----------------------------------------------------------------


def test_the_provider_list_is_valid_and_matches_by_number_or_word():
    data = network_data.get_data()
    assert data.provider_for(asn=16509).name == "Amazon Web Services"
    assert data.provider_for(names=("CLOUDFLARENET - Cloudflare, Inc.",)).name == "Cloudflare"
    assert data.provider_for(asn=64500, names=("Saltmarsh Logistics Ltd",)) is None
    assert data.provider_for(asn=64510).name == "Example Hosting (training)"
    assert data.name_words("Saltmarsh-Logistics, Ltd.") == {"saltmarsh", "logistics"}
    assert network_data.words("Société Générale S.A.") == ["societe", "generale", "s", "a"]


VALID = {
    "version": 1,
    "company_words": ["ltd"],
    "shared_providers": [{"name": "Cloud", "asns": [64496], "words": ["cloud"]}],
}


@pytest.mark.parametrize(
    "change",
    [
        lambda d: "not a mapping",
        lambda d: {**d, "extra": 1},
        lambda d: {**d, "version": 2},
        lambda d: {**d, "company_words": []},
        lambda d: {**d, "company_words": ["Not A Word"]},
        lambda d: {**d, "shared_providers": []},
        lambda d: {**d, "shared_providers": [{"name": "Cloud", "asns": [1], "colour": "x"}]},
        lambda d: {**d, "shared_providers": [{"name": " ", "asns": [1]}]},
        lambda d: {**d, "shared_providers": [{"name": "Cloud", "asns": []}]},
        lambda d: {**d, "shared_providers": [{"name": "Cloud", "asns": [0]}]},
        lambda d: {**d, "shared_providers": [{"name": "Cloud", "asns": [True]}]},
        lambda d: {**d, "shared_providers": [{"name": "Cloud", "asns": [2**32]}]},
        lambda d: {
            **d,
            "shared_providers": [{"name": "A", "asns": [7]}, {"name": "B", "asns": [7]}],
        },
        lambda d: {**d, "shared_providers": [{"name": "Cloud", "asns": [1], "words": "cloud"}]},
        lambda d: {**d, "shared_providers": [{"name": "Cloud", "asns": [1], "words": ["x"]}]},
    ],
)
def test_invalid_network_data_is_refused(change):
    network_data.parse(VALID)  # the base case is valid
    with pytest.raises(SchemaError):
        network_data.parse(change(VALID))


def test_a_broken_network_file_fails_the_system_check(tmp_path, monkeypatch):
    from knowledge import checks

    broken = tmp_path / "networks.yaml"
    broken.write_text("version: 9\n", encoding="utf-8")
    monkeypatch.setattr(checks, "load_networks", lambda: network_data.load(broken))
    errors = checks.knowledge_base_is_valid()
    assert [error.id for error in errors] == ["knowledge.E005"]


# --- Sources: parsing the public records ---------------------------------------------------------

BOOTSTRAP = {"services": [[["192.0.2.0/24"], ["https://rdap.registry.example.org/"]]]}
RDAP_NETWORK = {
    "name": "SALTMARSH-OFFICE",
    "handle": "NET-TEST-1",
    "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}],
    "entities": [
        {"roles": ["technical"], "vcardArray": ["vcard", [["fn", {}, "text", "NOC"]]]},
        {
            "roles": ["administrative"],
            "entities": [
                {
                    "roles": ["Registrant"],
                    "handle": "ORG-SL1-TEST",
                    "vcardArray": [
                        "vcard",
                        [["fn", {}, "text", "Ignored"], ["org", {}, "text", ["Saltmarsh", "Ltd"]]],
                    ],
                }
            ],
        },
    ],
}


def test_the_registry_record_names_the_block_and_its_registrant():
    asked = []

    def fetch(url):
        asked.append(url)
        return BOOTSTRAP if "iana" in url else RDAP_NETWORK

    facts = sources.registry_record("192.0.2.10", fetch=fetch)
    assert facts == {
        "network": "192.0.2.0/24",
        "name": "SALTMARSH-OFFICE",
        "handle": "NET-TEST-1",
        "registrant": "Saltmarsh Ltd",
        "registrant_handle": "ORG-SL1-TEST",
        "rdap": "https://rdap.registry.example.org/",
    }
    assert asked[-1] == "https://rdap.registry.example.org/ip/192.0.2.10"
    # No registry for the address, or an answer that is not an object: nothing.
    assert sources.registry_record("198.51.100.1", fetch=fetch) == {}
    assert (
        sources.registry_record("192.0.2.10", fetch=lambda url: BOOTSTRAP if "iana" in url else [])
        == {}
    )


def test_the_block_comes_from_the_range_when_no_cidr_is_given():
    assert sources.block_of({"startAddress": "198.51.100.0", "endAddress": "198.51.100.255"}) == (
        "198.51.100.0/24"
    )
    assert sources.block_of({"cidr0_cidrs": [{"v6prefix": "2001:db8::", "length": 32}]}) == (
        "2001:db8::/32"
    )
    assert sources.block_of({"cidr0_cidrs": [{"v4prefix": "bad", "length": 24}]}) == ""
    assert sources.block_of({}) == ""
    assert sources._registrant("not a list") == ("", "")
    deep = [
        {"entities": [{"entities": [{"entities": [{"entities": [{"roles": ["registrant"]}]}]}]}]}
    ]
    assert sources._registrant(deep) == ("", "")  # deeper than anyone nests them


def test_routing_records_are_read_from_team_cymru_dns_answers():
    assert sources.routing_name("192.0.2.10") == "10.2.0.192.origin.asn.cymru.com"
    assert sources.routing_name("2001:db8::1").endswith(".8.b.d.0.1.0.0.2.origin6.asn.cymru.com")
    records = ["junk", "64500 64501 | 192.0.2.0/24 | ZZ | arin | 2026-01-01"]
    assert sources.parse_routing(records) == {
        "asn": 64500,
        "asns": [64500, 64501],
        "prefix": "192.0.2.0/24",
    }
    assert sources.parse_routing(["64500 | not a prefix | ZZ"]) == {}
    assert sources.parse_routing(["NA | 192.0.2.0/24 | ZZ"]) == {}
    asked = []

    def lookup(name, rdtype):
        asked.append((name, rdtype))
        return ["64500 | 192.0.2.0/24 | ZZ | arin | 2026-01-01"]

    assert sources.routing("192.0.2.10", lookup=lookup)["asn"] == 64500
    assert asked == [("10.2.0.192.origin.asn.cymru.com", "TXT")]
    line = "64500 | ZZ | arin | 2026-01-01 | SALTMARSH-AS - Saltmarsh Logistics Ltd, ZZ"
    assert sources.as_name(64500, lookup=lambda name, rdtype: [line]) == (
        "SALTMARSH-AS - Saltmarsh Logistics Ltd, ZZ"
    )
    assert sources.parse_as_name(["64500 | ZZ"]) == ""


class FakeResponse:
    def __init__(self, body, status=200):
        self.body = body
        self.status = status
        self.closed = False
        self.raw = self

    def read(self, size, decode_content=True):
        return self.body[:size]

    def raise_for_status(self):
        if self.status >= 400:
            raise requests.HTTPError(f"{self.status}")

    def close(self):
        self.closed = True


def test_announced_prefixes_come_from_ripestat(monkeypatch, settings):
    body = (
        b'{"data": {"prefixes": [{"prefix": "192.0.2.0/24"}, {"prefix": "192.0.2.0/24"},'
        b' {"prefix": "2001:db8:5a17::/48"}, {"prefix": "nonsense"}, {}]}}'
    )
    calls = []

    def get(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResponse(body)

    monkeypatch.setattr(sources.requests, "get", get)
    settings.RIPESTAT_SOURCEAPP = ""
    assert sources.announced(64500) == ["192.0.2.0/24", "2001:db8:5a17::/48"]
    assert calls[0][1]["params"] == {"resource": "AS64500"}
    settings.RIPESTAT_SOURCEAPP = "example-instance"
    sources.announced(64500)
    assert calls[1][1]["params"]["sourceapp"] == "example-instance"
    monkeypatch.setattr(
        sources.requests,
        "get",
        lambda url, **kwargs: FakeResponse(b"x" * (sources.MAX_JSON_BYTES + 5)),
    )
    with pytest.raises(ValueError, match="too large"):
        sources.announced(64500)
    assert sources.parse_announced(None) == []
    live = sources.live()
    assert live.registry is sources.registry_record
    assert live.announced is sources.announced


# --- Find my networks --------------------------------------------------------------------------


def test_the_search_starts_from_the_organizations_own_addresses(acme, world):
    search = services.search_networks(acme, trigger=NetworkSearch.Trigger.MANUAL, user=acme.user)
    asked = set(world.asked_about("routing"))
    assert asked == {"198.51.100.7", "203.0.113.10", "203.0.113.20", "192.0.2.50", "2001:db8::5"}
    assert "203.0.113.99" not in asked
    assert "192.0.2.99" not in asked
    assert search.addresses == 5
    assert search.finished_at is not None
    assert not search.errors
    found = {c.network: c for c in NetworkCandidate.objects.filter(organization=acme)}
    assert {network: c.status for network, c in found.items()} == {
        "198.51.100.0/24": NetworkCandidate.Status.VERIFIED,
        "203.0.113.0/24": NetworkCandidate.Status.CANDIDATE,
        "192.0.2.0/24": NetworkCandidate.Status.SHARED,
        "2001:db8::/32": NetworkCandidate.Status.TOO_LARGE,
        "2001:db8:ac::/48": NetworkCandidate.Status.CANDIDATE,
    }
    web = found["203.0.113.0/24"]
    assert web.found_via == ["announced", "rdap", "routing"]
    assert web.holder == "Acme Freight Ltd"
    assert web.holder_handle == "ORG-AF1-TEST"
    assert web.origin_asn == 64501
    assert web.as_name.startswith("ACME-AS")
    assert sorted(web.addresses) == ["203.0.113.10", "203.0.113.20"]
    assert found["192.0.2.0/24"].provider == "Amazon Web Services"
    announced_only = found["2001:db8:ac::/48"]
    assert announced_only.found_via == ["announced"]
    assert announced_only.addresses == []
    assert announced_only.holder == "Acme Freight Ltd"  # its registry record, asked afterwards
    # RIPEstat is asked only about the AS that carries the organization's name.
    assert world.asked_about("announced") == [64501]
    assert (search.candidates, search.new, search.announced_lookups) == (5, 5, 1)
    event = AuditEvent.objects.get(action="networks.search", organization=acme)
    assert event.details["candidates"] == 5

    again = services.search_networks(acme, trigger=NetworkSearch.Trigger.SCHEDULE)
    assert again.new == 0
    assert NetworkCandidate.objects.filter(organization=acme).count() == 5


def test_ripestat_can_be_turned_off(acme, world, settings):
    settings.NETWORK_ANNOUNCED_PREFIXES = False
    search = services.search_networks(acme)
    assert world.asked_about("announced") == []
    assert search.announced_lookups == 0
    assert not NetworkCandidate.objects.filter(network="2001:db8:ac::/48").exists()


def test_the_search_caps_its_lookups(member, world):
    _, org, _ = member()
    verified_scope(org, "198.51.100.0/24")
    for host in range(1, 61):
        ip_asset(org, f"198.51.100.{host}")
    search = services.search_networks(org)
    assert search.addresses == services.MAX_ADDRESSES
    assert search.routing_lookups == services.MAX_ADDRESSES
    assert search.registry_lookups == services.MAX_REGISTRY_LOOKUPS


def test_announced_blocks_are_capped_per_search(acme, world, monkeypatch):
    """The cap counts every AS of the organization together, and RIPEstat is not asked again once
    it is reached."""
    monkeypatch.setattr(services, "MAX_PREFIXES", 4)
    world.routes["192.0.2.0/24"] = 64503  # asked first: 192.0.2.50 is the lowest address
    world.routes["2001:db8::/32"] = 64504
    world.names[64503] = "ACME-AS2 - Acme Freight Ltd, ZZ"
    world.names[64504] = "ACME-AS3 - Acme Freight Ltd, ZZ"
    world.announcements[64503] = ["192.0.2.0/26", "192.0.2.64/26", "192.0.2.128/26"]
    world.announcements[64504] = ["2001:db8:ad::/48"]
    search = services.search_networks(acme)
    announced = sorted(
        candidate.network
        for candidate in NetworkCandidate.objects.filter(organization=acme)
        if "announced" in candidate.found_via
    )
    # Three from the first AS, one from the second, none from the third.
    assert announced == ["192.0.2.0/26", "192.0.2.128/26", "192.0.2.64/26", "203.0.113.0/24"]
    assert world.asked_about("announced") == [64503, 64501]
    assert search.announced_lookups == 2


def test_source_errors_keep_only_their_type(acme, world):
    world.fail[("registry", "203.0.113.10")] = requests.ConnectionError("secret detail")
    world.fail[("routing", "192.0.2.50")] = ValueError("odd answer")
    world.fail["announced"] = requests.Timeout("slow")
    search = services.search_networks(acme)
    assert "registry record for 203.0.113.10: ConnectionError" in search.errors
    assert "routing record for 192.0.2.50: ValueError" in search.errors
    assert "announced prefixes of AS64501: Timeout" in search.errors
    assert not any("secret" in error for error in search.errors)
    assert search.finished_at is not None


def test_a_search_that_fails_still_ends(acme, world):
    world.fail["registry"] = RuntimeError("bug")
    with pytest.raises(RuntimeError):
        services.search_networks(acme)
    search = NetworkSearch.objects.get(organization=acme)
    assert search.finished_at is not None
    assert search.errors[-1] == "The search failed; the next one starts again."


def test_the_search_task_runs_a_search_started_by_the_page(acme, world):
    search = NetworkSearch.objects.create(
        organization=acme, trigger=NetworkSearch.Trigger.MANUAL, started_by=acme.user
    )
    assert tasks.search_organization(acme.pk, search.pk) == "5 networks, 5 new"
    search.refresh_from_db()
    assert search.finished_at is not None
    assert search.started_by == acme.user
    assert tasks.search_organization(acme.pk) == "5 networks, 0 new"
    assert NetworkSearch.objects.filter(trigger=NetworkSearch.Trigger.SCHEDULE).count() == 1
    assert tasks.search_organization(999999) == "missing"
    world.fail["registry"] = RuntimeError("bug")
    assert tasks.search_organization(acme.pk) == "failed"


# --- Proving a block is yours ------------------------------------------------------------------


def test_a_block_that_meets_all_four_conditions_becomes_a_verified_network(acme, world):
    services.search_networks(acme)
    candidate = NetworkCandidate.objects.get(organization=acme, network="203.0.113.0/24")
    result = services.verify(candidate, user=acme.user)
    assert result["ok"], result
    assert [c["name"] for c in result["conditions"]] == [
        "size",
        "not shared",
        "registry",
        "reverse DNS",
    ]
    assert result["conditions"][2]["detail"] == (
        "Same registrant (ORG-AF1-TEST) as 198.51.100.0/24, which you verified."
    )
    assert {row["result"] for row in result["reverse_names"]} == {"points back"}
    scope = Scope.objects.get(organization=acme, value="203.0.113.0/24")
    assert scope.is_active
    proof = scope.proofs.get()
    assert proof.method == OwnershipProof.Method.REGISTRY_RDNS
    assert proof.status == OwnershipProof.Status.VERIFIED
    assert proof.valid_until > timezone.now() + timedelta(days=80)
    candidate.refresh_from_db()
    assert candidate.status == NetworkCandidate.Status.VERIFIED
    assert candidate.evidence["ok"]
    assert candidate.checked_at is not None
    event = AuditEvent.objects.get(action="network.verified", organization=acme)
    assert event.details["reverse_names"] == 2
    with pytest.raises(ValidationError):
        services.verify(candidate, user=acme.user)  # already verified


def test_a_name_match_is_enough_without_an_anchor(acme, world):
    """With no other verified block of the same registrant, the name must match."""
    result = services.check_ownership(acme, "2001:db8:ac::/48")
    registry = result["conditions"][2]
    assert registry["ok"]
    assert registry["detail"] == "The registry names Acme Freight Ltd."


def test_a_block_proven_only_this_way_is_not_an_anchor(acme, world):
    services.search_networks(acme)
    office = NetworkCandidate.objects.get(organization=acme, network="198.51.100.0/24")
    assert services.anchor_handles(acme) == {"ORG-AF1-TEST": "198.51.100.0/24"}
    # The office network proven by the registry alone would not vouch for another block.
    scope = Scope.objects.get(organization=acme, value="198.51.100.0/24")
    scope.proofs.update(method=OwnershipProof.Method.REGISTRY_RDNS)
    assert services.anchor_handles(acme) == {}
    office.holder_handle = ""
    office.save()
    assert services.anchor_handles(acme) == {}


@pytest.mark.parametrize(
    ("value", "change", "condition", "detail"),
    [
        ("203.0.0.0/16", lambda w: None, "size", "Only blocks from /20 to /32"),
        (
            "203.0.113.0/24",
            lambda w: w.routes.update({"203.0.113.0/24": 16509}),
            "not shared",
            "Amazon Web Services holds or routes it",
        ),
        (
            "203.0.113.0/24",
            lambda w: w.blocks["203.0.113.0/24"].update(
                registrant="Other Company GmbH", registrant_handle="ORG-OTHER"
            ),
            "registry",
            "The registry names Other Company GmbH, not Acme Freight.",
        ),
        (
            "203.0.113.0/24",
            lambda w: w.blocks["203.0.113.0/24"].update(
                registrant="", registrant_handle="", name=""
            ),
            "registry",
            "The registry record names no registrant.",
        ),
        (
            "203.0.113.0/24",
            lambda w: w.blocks.update({"203.0.113.0/25": w.blocks.pop("203.0.113.0/24")}),
            "registry",
            "No registry record covers the whole block.",
        ),
        (
            "203.0.113.0/24",
            lambda w: w.fail.update({"registry": requests.ConnectionError("down")}),
            "registry",
            "The registry did not answer; try again later.",
        ),
        (
            "203.0.113.0/24",
            lambda w: w.records.pop((ptr("203.0.113.20"), "PTR")),
            "reverse DNS",
            "1 of the sampled addresses point back to your domains; 2 are needed.",
        ),
        (
            "203.0.113.0/24",
            lambda w: w.records.update({("mail.example.net", "A"): ["198.51.100.9"]}),
            "reverse DNS",
            "1 of the sampled addresses point back to your domains; 2 are needed.",
        ),
        (
            "203.0.113.0/24",
            lambda w: w.records.update({(ptr("203.0.113.30"), "PTR"): ["shop.example.org"]}),
            "reverse DNS",
            "203.0.113.30 points to shop.example.org, outside your verified domains",
        ),
    ],
)
def test_every_refusal_names_the_condition_that_failed(acme, value, change, condition, detail):
    the_world = acme_world()
    change(the_world)
    result = services.check_ownership(acme, value, src=the_world.sources())
    assert not result["ok"]
    failed = [c for c in result["conditions"] if not c["ok"]]
    assert failed[0]["name"] == condition
    assert detail in failed[0]["detail"]
    assert services.failed_condition(result) == failed[0]["detail"]


def test_a_failed_check_marks_the_candidate_not_proven(acme, world):
    services.search_networks(acme)
    candidate = NetworkCandidate.objects.get(organization=acme, network="203.0.113.0/24")
    world.records.pop((ptr("203.0.113.20"), "PTR"))
    result = services.verify(candidate, user=acme.user)
    assert not result["ok"]
    candidate.refresh_from_db()
    assert candidate.status == NetworkCandidate.Status.NOT_PROVEN
    assert not Scope.objects.filter(organization=acme, value="203.0.113.0/24").exists()
    event = AuditEvent.objects.get(action="network.not_proven", organization=acme)
    assert "2 are needed" in event.details["reason"]
    # A later search keeps the refusal visible; a later check can still succeed.
    services.search_networks(acme)
    candidate.refresh_from_db()
    assert candidate.status == NetworkCandidate.Status.NOT_PROVEN
    world.records[(ptr("203.0.113.20"), "PTR")] = ["mail.example.net"]
    assert services.verify(candidate, user=acme.user)["ok"]


def test_shared_and_large_blocks_cannot_be_added(acme, world):
    services.search_networks(acme)
    for network in ("192.0.2.0/24", "2001:db8::/32"):
        candidate = NetworkCandidate.objects.get(organization=acme, network=network)
        with pytest.raises(ValidationError):
            services.verify(candidate, user=acme.user)


def test_the_sample_puts_known_addresses_first_and_spreads_the_rest():
    network = ipaddress.ip_network("203.0.113.0/24")
    chosen = services.sample(network, ["203.0.113.200", "203.0.113.200", "203.0.113.7"])
    assert chosen[:2] == ["203.0.113.200", "203.0.113.7"]
    assert len(chosen) == services.SAMPLE
    assert len(set(chosen)) == services.SAMPLE
    small = ipaddress.ip_network("203.0.113.0/30")
    assert services.sample(small, []) == [str(address) for address in small]


def test_odd_dns_answers_do_not_stop_the_check(acme):
    the_world = acme_world()
    the_world.fail[("dns", ptr("203.0.113.15"))] = ValueError("bad label")
    result = services.check_ownership(acme, "203.0.113.0/24", src=the_world.sources())
    assert result["ok"]


def test_the_registry_proof_is_offered_and_rechecked_like_the_others(acme, world, settings):
    scope = Scope.objects.create(organization=acme, kind=Scope.Kind.CIDR, value="203.0.113.0/24")
    assert OwnershipProof.Method.REGISTRY_RDNS in verification.methods_for(scope)
    proof = verification.start_proof(
        scope, OwnershipProof.Method.REGISTRY_RDNS, requested_by=acme.user
    )
    from django.test import Client

    client = Client()
    client.force_login(acme.user)
    page = client.get(reverse("scopes:detail", args=[acme.slug, scope.pk])).content.decode()
    assert "Nothing to publish" in page
    result = verification.check_proof(proof)
    assert result.ok
    assert "registry names you" in result.detail
    scope.refresh_from_db()
    assert scope.is_active
    # Near expiry the proof is checked again; when reverse DNS no longer points back it lapses.
    proof.refresh_from_db()
    proof.valid_until = timezone.now() + timedelta(days=1)
    proof.last_checked_at = timezone.now() - timedelta(days=1)
    proof.save(update_fields=["valid_until", "last_checked_at"])
    world.records.pop((ptr("203.0.113.20"), "PTR"))
    stats = verification.refresh_due_proofs()
    assert stats["rechecked"] == 1
    assert stats["renewed"] == 0
    proof.refresh_from_db()
    assert "2 are needed" in proof.last_error


# --- The pages -----------------------------------------------------------------------------------


@pytest.fixture
def started(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "networks.views.background.start", lambda task, *args: calls.append((task.name, args))
    )
    return calls


def test_members_see_the_networks_and_only_analysts_search(client, acme, world, member, started):
    services.search_networks(acme)
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=acme)
    outsider, _, _ = member()
    list_url = reverse("networks:list", args=[acme.slug])
    client.force_login(outsider)
    assert client.get(list_url).status_code == 404
    client.force_login(viewer)
    page = client.get(list_url).content.decode()
    assert "203.0.113.0/24" in page
    assert "May be yours" in page
    assert "Shared provider" in page
    assert "Amazon Web Services" in page
    assert reverse("networks:search", args=[acme.slug]) not in page  # no button for a viewer
    assert client.post(reverse("networks:search", args=[acme.slug])).status_code == 403
    candidate = NetworkCandidate.objects.get(organization=acme, network="203.0.113.0/24")
    detail_url = reverse("networks:detail", args=[acme.slug, candidate.pk])
    assert client.get(detail_url).status_code == 200
    assert (
        client.post(reverse("networks:verify", args=[acme.slug, candidate.pk])).status_code == 403
    )
    assert started == []


def test_find_my_networks_starts_one_search_at_a_time(client, acme, started, monkeypatch):
    client.force_login(acme.user)
    url = reverse("networks:search", args=[acme.slug])
    response = client.post(url, follow=True)
    assert "Search started" in response.content.decode()
    search = NetworkSearch.objects.get(organization=acme)
    assert (search.trigger, search.started_by) == ("manual", acme.user)
    assert started == [("networks.search_organization", (acme.pk, search.pk))]
    assert AuditEvent.objects.filter(action="networks.started", organization=acme).exists()
    page = client.get(reverse("networks:list", args=[acme.slug])).content.decode()
    assert 'http-equiv="refresh"' in page
    assert "Running" in page
    assert "already running" in client.post(url, follow=True).content.decode()
    search.finished_at = timezone.now()
    search.save()
    monkeypatch.setattr("networks.views.SEARCHES_PER_HOUR", 1)
    assert "Too many searches" in client.post(url, follow=True).content.decode()


def test_the_search_needs_a_verified_scope(client, member, started):
    user, org, _ = member(role=Membership.Role.ADMIN)
    client.force_login(user)
    page = client.get(reverse("networks:list", args=[org.slug])).content.decode()
    assert "Verify a domain or a network first" in page
    response = client.post(reverse("networks:search", args=[org.slug]), follow=True)
    assert "Verify a domain or a network first" in response.content.decode()
    assert started == []


def test_check_and_add_from_the_page(client, acme, world, settings):
    services.search_networks(acme)
    client.force_login(acme.user)
    candidate = NetworkCandidate.objects.get(organization=acme, network="203.0.113.0/24")
    detail_url = reverse("networks:detail", args=[acme.slug, candidate.pk])
    page = client.get(detail_url).content.decode()
    assert "Check and add" in page
    assert "Not checked yet" in page

    world.records.pop((ptr("203.0.113.20"), "PTR"))
    verify_url = reverse("networks:verify", args=[acme.slug, candidate.pk])
    page = client.post(verify_url, follow=True).content.decode()
    assert "Not added: 1 of the sampled addresses point back" in page
    assert "Reverse DNS points to your domains" in page
    assert "Your domain, and back" in page

    world.records[(ptr("203.0.113.20"), "PTR")] = ["mail.example.net"]
    page = client.post(verify_url, follow=True).content.decode()
    assert "is now one of your verified networks" in page
    assert "Sign rules of engagement" in page
    assert Scope.objects.filter(organization=acme, value="203.0.113.0/24").exists()

    settings.OWNERSHIP_CHECKS_PER_HOUR = 2
    page = client.post(verify_url, follow=True).content.decode()
    assert "Too many checks" in page

    shared = NetworkCandidate.objects.get(organization=acme, network="192.0.2.0/24")
    page = client.get(reverse("networks:detail", args=[acme.slug, shared.pk])).content.decode()
    assert "Amazon Web Services holds or carries this block" in page
    assert "Check and add" not in page
    page = client.post(
        reverse("networks:verify", args=[acme.slug, shared.pk]), follow=True
    ).content.decode()
    assert "cannot be added this way" in page
    large = NetworkCandidate.objects.get(organization=acme, network="2001:db8::/32")
    page = client.get(reverse("networks:detail", args=[acme.slug, large.pk])).content.decode()
    assert "too large to prove this way" in page


def test_the_list_links_verified_networks_to_their_scope(client, acme, world):
    services.search_networks(acme)
    client.force_login(acme.user)
    page = client.get(reverse("networks:list", args=[acme.slug])).content.decode()
    office = Scope.objects.get(organization=acme, value="198.51.100.0/24")
    assert reverse("scopes:detail", args=[acme.slug, office.pk]) in page
    candidate = NetworkCandidate.objects.get(organization=acme, network="198.51.100.0/24")
    page = client.get(reverse("networks:detail", args=[acme.slug, candidate.pk])).content.decode()
    assert "Verified network" in page
    assert "Sign rules of engagement" in page


# --- Training scenario and local mode ------------------------------------------------------------


def test_the_training_scenario_finds_its_networks_from_recordings(logistics):
    organization, _ = logistics
    search = NetworkSearch.objects.get(organization=organization)
    assert search.trigger == NetworkSearch.Trigger.TRAINING
    assert not search.errors
    statuses = dict(
        NetworkCandidate.objects.filter(organization=organization).values_list("network", "status")
    )
    assert statuses == {
        "192.0.2.0/24": "verified",
        "198.51.100.0/24": "verified",
        "2001:db8:5a17::/48": "candidate",
        "203.0.113.0/24": "shared",
    }
    hosting = NetworkCandidate.objects.get(organization=organization, network="203.0.113.0/24")
    assert hosting.provider == "Example Hosting (training)"
    # The IPv6 block can be proven from the recordings alone.
    candidate = NetworkCandidate.objects.get(
        organization=organization, network="2001:db8:5a17::/48"
    )
    admin = Membership.objects.filter(organization=organization).first().user
    result = services.verify(candidate, user=admin)
    assert result["ok"], services.failed_condition(result)
    assert result["conditions"][2]["detail"].startswith("Same registrant (ORG-SL1-TEST)")


def test_the_base_training_scenario_has_no_network_search(make_user):
    user = make_user(username="base")
    call_command(
        "load_training_data", username=user.username, scenario="logistics", stdout=io.StringIO()
    )
    assert not NetworkSearch.objects.exists()
    assert not NetworkCandidate.objects.exists()


def test_local_mode_adds_the_networks_once(member):
    from core import local_mode
    from inventory.management.commands.load_training_data import DEFAULT_NAMES
    from validation.models import TestRun

    user, organization, _ = member(
        role=Membership.Role.ADMIN, name=DEFAULT_NAMES["logistics"], is_training=True
    )
    verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    local_mode._add_networks(user)
    local_mode._add_networks(user)
    assert NetworkSearch.objects.filter(organization=organization).count() == 1
    assert not TestRun.objects.filter(kind=TestRun.Kind.SWEEP).exists()  # no office network
    NetworkSearch.objects.create(organization=organization, trigger="manual")
    local_mode._end_interrupted_jobs()
    assert not NetworkSearch.objects.filter(finished_at__isnull=True).exists()
    assert training.record_training_search(organization, user) is False


def test_the_training_search_needs_the_training_domain(member):
    user, organization, _ = member(is_training=True)
    assert training.record_training_search(organization, user) is False
    assert training.registry("2001:db8:ffff::1") == {}
    assert training.routing("2001:db8:ffff::1") == {}
