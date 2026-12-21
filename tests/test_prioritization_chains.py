"""Explainable priorities: the breakdown of every score, exposure chains from a versioned rules
file, and one stable order everywhere."""

from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml
from django.conf import settings
from django.urls import reverse
from django.utils import timezone

from inventory.importers import Row, parse_inventory
from inventory.services import run_import
from knowledge import combinations as rules_file
from knowledge.registry import definition, get_knowledge_base
from knowledge.schema import SchemaError
from orgs.models import Membership
from remediation import combinations, lifecycle, prioritization, services
from remediation.models import Finding
from tests.test_inventory_import import verified_scope
from vulns.models import KevEntry

pytestmark = pytest.mark.django_db
VPN = Row(ip="198.51.100.20", port=443, protocol="ssl-vpn", vendor="Fortinet", product="FortiGate")
PANEL = Row(ip="198.51.100.20", port=8443, protocol="admin-panel", product="Jenkins")
REDIS = Row(ip="198.51.100.30", port=6379, protocol="redis", product="Redis")
VNC = Row(ip="198.51.100.40", port=5900, protocol="vnc", product="RealVNC")
BACNET = Row(ip="198.51.100.40", port=47808, transport="udp", protocol="bacnet")


@pytest.fixture
def org(member):
    user, org, _ = member(role=Membership.Role.ADMIN)
    second, _, _ = member(role=Membership.Role.ADMIN, org=org)
    org.user, org.second = user, second
    verified_scope(org, "198.51.100.0/24")
    KevEntry.objects.create(
        cve_id="CVE-2024-21762",
        vendor_project="Fortinet",
        product="FortiOS",
        vulnerability_name="Fortinet FortiOS Out-of-Bound Write Vulnerability",
        date_added=date(2024, 2, 9),
    )
    return org


def load(org, *rows):
    run_import(org, list(rows), source="inventory")


def finding(org, port) -> Finding:
    return Finding.objects.get(organization=org, asset__port=port)


def chain_ids(item: Finding) -> list[str]:
    return [c["rule"] for c in item.decision.get("combinations", [])]


# --- The rules file ---------------------------------------------------------------------------


def test_the_rules_file_names_real_fingerprints_and_cited_sources():
    knowledge = get_knowledge_base()
    research = Path(settings.BASE_DIR, "docs", "research.md").read_text(encoding="utf-8")
    rules = rules_file.load_rules()
    assert [rule.id for rule in rules] == [
        "admin-panel-with-exploited-flaw",
        "open-data-store-on-public-address",
        "remote-access-beside-industrial-protocol",
        "unlisted-service-with-known-risk",
        "lookalike-domain-with-mail",
        "lookalike-domain-with-fresh-site",
        "lookalike-domain-ready-for-phishing",
        "forged-mail-delivered-without-enforcement",
        "own-mail-failing-under-enforcement",
        "public-bucket-anyone-can-write",
        "cloud-firewall-opens-critical-port",
        "public-database-open-to-everyone",
        "ai-keys-without-a-spending-alert",
        "attacked-and-never-fixed-again",
        "ransomware-flaw-on-public-address",
        "file-sharing-on-public-address",
        "lapsed-vendor-access-on-remote-or-industrial-host",
        "tool-calls-it-serious",
    ]
    for rule in rules:
        for condition in rule.when:
            for fingerprint in condition.fingerprint:
                # A fingerprint of the knowledge packs, or a surface-change type (ADR 0010).
                known = knowledge.get(fingerprint) or definition(fingerprint)
                assert known is not None, fingerprint
        for reference in rule.evidence:
            assert f"| {reference} |" in research, reference


def _data():
    return yaml.safe_load(rules_file.COMBINATIONS_FILE.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d.update(version=3), "unsupported"),
        (lambda d: d["rules"][0].update(colour="red"), "unknown keys"),
        (lambda d: d["rules"][0].pop("evidence"), "missing keys"),
        (lambda d: d["rules"][0].update(scope="network"), "scope"),
        (lambda d: d["rules"][0].update(raise_={"to": "urgent"}), "unknown keys"),
        (lambda d: d["rules"][0].update({"raise": {"to": "critical"}}), "raise.to"),
        (lambda d: d["rules"][0].update({"raise": {"to": "urgent", "by": 1}}), "either to or by"),
        (lambda d: d["rules"][2].update({"raise": {"by": 5}}), "raise.by"),
        (lambda d: d["rules"][1]["when"].append({"kev": True}), "exactly one condition"),
        (lambda d: d["rules"][0]["when"][0].update(port=443), "unknown condition keys"),
        (lambda d: d["rules"][1]["when"][0].update(pack=["spaceships"]), "pack"),
        (lambda d: d["rules"][1]["when"][0].update(public="yes"), "true or false"),
        (lambda d: d["rules"][0].update(explanation="{secret} is exposed"), "placeholders"),
        (lambda d: d["rules"][0].update(evidence=["somewhere"]), "evidence"),
        (lambda d: d["rules"].append(dict(d["rules"][0])), "duplicate"),
    ],
)
def test_the_rules_are_validated_strictly(mutate, message):
    data = _data()
    mutate(data)
    with pytest.raises(SchemaError, match=message):
        rules_file.parse_rules(data)


def test_a_rule_only_raises_and_never_past_immediate():
    for rule in rules_file.load_rules():
        for priority in rules_file.PRIORITIES:
            result = rule.result(priority)
            assert rules_file.PRIORITIES.index(result) >= rules_file.PRIORITIES.index(priority)
    by_two = rules_file.Rule("x", "x", "service", (), "x", ("R1.1",), by=2)
    assert by_two.result("urgent") == "immediate"
    assert by_two.result("monitor") == "urgent"


# --- Each rule ---------------------------------------------------------------------------------


def test_an_admin_panel_next_to_an_exploited_flaw_makes_both_immediate(org):
    load(org, VPN, PANEL)
    panel, vpn = finding(org, 8443), finding(org, 443)
    assert panel.decision["base_priority"] == "planned"
    assert panel.priority == "immediate"
    assert chain_ids(panel) == ["admin-panel-with-exploited-flaw"]
    chain = panel.decision["combinations"][0]
    assert (chain["from"], chain["to"], chain["raised"]) == ("planned", "immediate", True)
    assert chain["with"][0]["endpoint"] == "198.51.100.20:443/tcp"
    assert "198.51.100.20 exposes an administration panel" in chain["explanation"]
    # The flaw was Immediate already: the chain is explained, the priority does not move.
    assert vpn.priority == "immediate"
    assert vpn.decision["combinations"][0]["raised"] is False
    assert panel.due_at == panel.opened_at + timedelta(days=3)  # the deadline follows


def test_the_same_services_on_different_hosts_are_not_a_chain(org):
    load(org, VPN, Row(ip="198.51.100.21", port=8443, protocol="admin-panel", product="Jenkins"))
    panel = Finding.objects.get(organization=org, asset__ip="198.51.100.21")
    assert panel.priority == panel.decision["base_priority"] == "planned"
    assert chain_ids(panel) == []


def test_a_data_store_on_a_public_address_is_at_least_urgent(org):
    load(org, REDIS)
    redis = finding(org, 6379)
    assert chain_ids(redis) == ["open-data-store-on-public-address"]
    assert prioritization.PRIORITY_RANK[redis.priority] >= prioritization.PRIORITY_RANK["urgent"]
    condition = rules_file.load_rules()[1].when[0]
    facts = combinations.facts(redis)
    assert condition.matches(facts)
    assert not condition.matches({**facts, "public": False})
    assert not condition.matches({**facts, "authentication": "required"})


def test_remote_access_beside_a_building_controller_raises_both_one_level(org):
    load(org, VNC, BACNET)
    for port in (5900, 47808):
        item = finding(org, port)
        base = item.decision["base_priority"]
        expected = rules_file.PRIORITIES[min(rules_file.PRIORITIES.index(base) + 1, 3)]
        assert item.priority == expected
        assert chain_ids(item) == ["remote-access-beside-industrial-protocol"]


def test_matching_rules_do_not_add_up(org):
    load(org, REDIS)
    redis = finding(org, 6379)
    stacked = [
        rules_file.Rule("a", "a", "service", (), "x", ("R1.1",), by=1),
        rules_file.Rule("b", "b", "service", (), "x", ("R1.1",), by=1),
    ]
    results = [rule.result(redis.decision["base_priority"]) for rule in stacked]
    assert len(set(results)) == 1  # both give the same level: the highest wins, no sum


def test_a_broken_chain_stops_raising_the_other_finding(org, client):
    load(org, VPN, PANEL)
    vpn, panel = finding(org, 443), finding(org, 8443)
    assert panel.priority == "immediate"
    Finding.objects.filter(pk=vpn.pk).update(status=Finding.Status.RESOLVED)
    combinations.apply(org)
    panel.refresh_from_db()
    assert panel.priority == "planned"
    assert chain_ids(panel) == []
    # An accepted risk breaks the chain too.
    Finding.objects.filter(pk=vpn.pk).update(status=Finding.Status.OPEN)
    combinations.apply(org)
    panel.refresh_from_db()
    assert panel.priority == "immediate"
    acceptance = lifecycle.request_acceptance(
        vpn,
        user=org.user,
        reason="The gateway is replaced on Friday by the network team.",
        expires_on=timezone.localdate() + timedelta(days=7),
    )
    lifecycle.approve_acceptance(acceptance, approver=org.second)
    panel.refresh_from_db()
    assert panel.priority == "planned"


def test_applying_the_rules_twice_changes_nothing(org):
    load(org, VPN, PANEL, VNC, BACNET, REDIS)
    before = {f.pk: (f.priority, f.decision) for f in Finding.objects.filter(organization=org)}
    assert combinations.apply(org) == 0
    after = {f.pk: (f.priority, f.decision) for f in Finding.objects.filter(organization=org)}
    assert before == after


# --- Breakdown and order -------------------------------------------------------------------------


def test_the_breakdown_adds_up_to_the_score_and_names_kev(org):
    load(org, VPN, PANEL, REDIS)
    for item in Finding.objects.filter(organization=org):
        rows = prioritization.breakdown(item.decision)
        assert [row["key"] for row in rows] == [
            "exploitation",
            "exposure",
            "automatable",
            "human_impact",
        ]
        assert sum(row["points"] for row in rows) == item.score
        assert all(0 <= row["points"] <= row["maximum"] for row in rows)
    vpn = finding(org, 443)
    assert vpn.decision["kev"]["cves"] == ["CVE-2024-21762"]
    assert vpn.decision["inputs"]["exploitation"] == "active"


def test_a_decision_stored_without_points_still_explains_itself():
    legacy = {
        "inputs": {
            "exploitation": "public",
            "exposure": "open",
            "automatable": True,
            "human_impact": "medium",
        },
        "reasons": ["a", "b", "c", "d"],
    }
    rows = prioritization.breakdown(legacy)
    assert [row["points"] for row in rows] == [1, 1, 1, 1]
    assert prioritization.breakdown({}) == []


def test_the_final_order_is_stable(org):
    seen = timezone.now() - timedelta(days=2)
    twins = [
        Row(ip=f"198.51.100.{n}", port=3389, protocol="rdp", observed_at=seen) for n in (61, 62, 63)
    ]
    load(org, *twins, VPN, PANEL, REDIS)
    active = Finding.objects.filter(organization=org, status__in=Finding.ACTIVE_STATUSES)
    first = list(services.ranked(active).values_list("pk", flat=True))
    for _ in range(3):
        combinations.apply(org)
        assert list(services.ranked(active).values_list("pk", flat=True)) == first
    rdp = [pk for pk in first if Finding.objects.get(pk=pk).asset.port == 3389]
    assert rdp == sorted(rdp)  # equal priority, EPSS, score and age: the id decides
    ranks = [Finding.objects.get(pk=pk).priority_rank for pk in first]
    assert ranks == sorted(ranks, reverse=True)
    for place, pk in enumerate(first, start=1):
        assert services.position(Finding.objects.get(pk=pk), active) == (place, len(first))


def test_the_finding_page_explains_its_place_its_points_and_its_chain(client, org):
    load(org, VPN, PANEL)
    panel = finding(org, 8443)
    client.force_login(org.user)
    url = reverse("remediation:detail", args=[org.slug, panel.pk])
    page = client.get(url).content.decode()
    assert "Why it has this urgency" in page
    assert "Number <strong>" in page
    assert "Exploitation evidence" in page
    assert "Human impact" in page
    assert "/ 7" in page
    assert "Problems that make each other worse" in page
    assert "Administration panel and an exploited flaw on the same host" in page
    assert "Planned → Immediate" in page
    assert "198.51.100.20:443/tcp" in page
    vpn_page = client.get(reverse("remediation:detail", args=[org.slug, finding(org, 443).pk]))
    text = vpn_page.content.decode()
    assert "KEV adds" in text
    assert "CVE-2024-21762" in text
    assert "Already Immediate" in text
    # Both Immediate, no EPSS: the higher score (the exploited gateway) comes first.
    listing = client.get(reverse("remediation:list", args=[org.slug])).content.decode()
    assert listing.index("VPN or remote-access gateway") < listing.index("Code or build server")


def test_the_example_file_raises_priorities_in_the_training_scenario(make_user):
    from django.core.management import call_command

    from orgs.models import Organization

    make_user(username="trainer")
    call_command("load_training_data", username="trainer")
    org = Organization.objects.get(slug="saltmarsh-logistics-training")
    before = {
        f.asset.endpoint: f.priority
        for f in Finding.objects.filter(organization=org).select_related("asset")
    }
    path = Path(settings.BASE_DIR, "examples", "training", "exposure-chains.csv")
    with path.open(encoding="utf-8", newline="") as handle:
        run_import(org, parse_inventory(handle), source="inventory")
    panel = Finding.objects.get(organization=org, asset__ip="198.51.100.20", asset__port=8443)
    assert panel.priority == "immediate"
    assert chain_ids(panel) == ["admin-panel-with-exploited-flaw"]
    vnc = Finding.objects.get(organization=org, asset__ip="198.51.100.40", asset__port=5900)
    assert chain_ids(vnc) == ["remote-access-beside-industrial-protocol"]
    unchanged = {
        endpoint: Finding.objects.get(
            organization=org,
            asset__ip=endpoint.split(":")[0],
            asset__port=int(endpoint.split(":")[1].split("/")[0]),
        ).priority
        for endpoint in before
    }
    assert unchanged == before  # the landing page's six services keep their priorities
