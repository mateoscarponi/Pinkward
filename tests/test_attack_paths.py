"""The attack path map (ADR 0017).

The graph is read from each finding's stored decision, so the map says what the problem pages say.
The layout never overlaps two nodes, the page and the details of each node show only the
organization's own open, visible findings, the keyboard order follows the columns, and the page's
only script is the platform's own file, pinned by its hash. Nothing here reaches the network.
"""

from __future__ import annotations

import base64
import hashlib
import io
import itertools
import os
import re
import time
from pathlib import Path

import pytest
from django.core.management import call_command
from django.template import Context, Template
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from attack_paths import graph as paths
from attack_paths import layout
from attack_paths.views import DETAILS_HEADER
from core import navigation
from core.templatetags import scripts
from inventory.models import Asset
from knowledge.registry import definition
from orgs.models import Membership, Organization
from remediation import prioritization
from remediation.models import Finding
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "static" / "js" / "attack-paths.js"
STYLES = ROOT / "static" / "css" / "app.css"
RULE = "unlisted-service-with-known-risk"


# --- Building blocks, without a database -------------------------------------------------------


def _asset(pk, *, ip="192.0.2.10", port=None, kind=Asset.Kind.SERVICE, identifier="", **extra):
    return Asset(pk=pk, kind=kind, ip=ip, port=port, identifier=identifier, **extra)


def _chain(*members, base="urgent", to="immediate", rule=RULE, name="Unlisted service"):
    """The stored combination of the first member, as remediation/combinations.py writes it."""
    _first, *others = members
    return {
        "rule": rule,
        "name": name,
        "explanation": "Problems that make each other worse.",
        "from": base,
        "to": to,
        "raised": base != to,
        "with": [{"id": m.pk, "title": m.title, "endpoint": m.asset.endpoint} for m in others],
        "evidence": ["R11.2"],
    }


def _finding(pk, asset, priority, title=None, **decision):
    return Finding(
        pk=pk,
        asset=asset,
        title=title or f"Problem {pk}",
        priority=priority,
        priority_rank=prioritization.PRIORITY_RANK[priority],
        decision={"priority": priority, "rule": f"Rule of {pk}.", **decision},
        cves=[],
    )


def _link(rule=RULE, **chains):
    """Give each finding its side of one chain: ``_link(a=..., b=...)`` in rank order."""
    members = list(chains.values())
    for finding in members:
        others = [finding, *(m for m in members if m is not finding)]
        entry = _chain(*others, base=finding.decision.get("base_priority", finding.priority))
        entry["rule"] = rule
        finding.decision.setdefault("combinations", []).append(entry)
    return members


@pytest.fixture
def sample():
    """One address with two services and a problem on the address itself, a domain, and a chain
    between the two services' problems."""
    vpn = _asset(10, port=443, fingerprint_id="ssl-vpn-gateway", hostname="vpn.example.com")
    search = _asset(11, port=9200, fingerprint_id="elasticsearch")
    address = _asset(12, kind=Asset.Kind.IP, identifier="192.0.2.10")
    domain = _asset(20, ip=None, kind=Asset.Kind.DOMAIN, identifier="example.com")
    gateway = _finding(1, vpn, "immediate", "VPN gateway with a known flaw", base_priority="urgent")
    open_search = _finding(2, search, "urgent", "Search engine open to everyone")
    ping = _finding(3, address, "monitor", "Address answers")
    mail = _finding(4, domain, "planned", "Mail domain without enforcement")
    _link(gateway=gateway, search=open_search)
    gateway.decision["combinations"][0]["to"] = "immediate"
    open_search.decision["combinations"][0].update(to="urgent", raised=False)
    return [gateway, open_search, mail, ping]


def test_the_graph_has_hosts_services_problems_and_chains(sample):
    graph = paths.build(sample)

    kinds = {key: node.kind for key, node in graph.nodes.items()}
    chain = next(key for key, kind in kinds.items() if kind == "chain")
    assert kinds == {
        "h10": "host",
        "s10": "service",
        "s11": "service",
        "f1": "problem",
        "f2": "problem",
        "f3": "problem",
        "h20": "host",
        "f4": "problem",
        chain: "chain",
    }
    assert chain == f"c-{RULE}-1-2"
    assert all(paths.KEY.match(key) for key in kinds)
    assert set(graph.edges) == {
        ("h10", "s10"),
        ("s10", "f1"),
        ("h10", "s11"),
        ("s11", "f2"),
        ("h10", "f3"),  # a problem of the address itself hangs from the host
        ("h20", "f4"),
        ("f1", chain),
        ("f2", chain),
    }
    # A host, service or chain takes the priority of its most urgent problem.
    assert graph.nodes["h10"].priority == "immediate"
    assert graph.nodes["s11"].priority == "urgent"
    assert graph.nodes[chain].priority == "immediate"
    assert graph.nodes["f1"].chains == graph.nodes["f2"].chains == 1
    assert graph.nodes["f3"].chains == 0
    # Addresses group by address; anything else is a host of its own, named by its kind.
    assert graph.hosts == [("h10", "192.0.2.10"), ("h20", "example.com")]
    assert graph.nodes["h10"].title == "192.0.2.10 · vpn.example.com"
    assert graph.nodes["h20"].title == "Domain: example.com"
    assert graph.nodes["s10"].label == paths.short(f"443/tcp {definition('ssl-vpn-gateway').name}")
    assert graph.nodes["s10"].title == f"192.0.2.10:443/tcp · {definition('ssl-vpn-gateway').name}"
    assert (graph.total, graph.truncated, graph.problems) == (4, False, 4)


def test_addresses_are_ordered_by_number_and_names_after_them():
    labels = ["example.org", "192.0.2.10", "2001:db8::1", "192.0.2.9", "Example.com"]

    assert sorted(labels, key=paths.host_order) == [
        "192.0.2.9",
        "192.0.2.10",
        "2001:db8::1",
        "Example.com",
        "example.org",
    ]
    findings = [
        _finding(pk, _asset(pk, ip=f"192.0.2.{pk}", port=22), "urgent") for pk in (10, 9, 100)
    ]
    graph = paths.build(findings)
    assert [key for key, _ in graph.hosts] == ["h9", "h10", "h100"]
    assert sorted(graph.of_kind("host"), key=lambda n: n.y)[0].key == "h9"


def test_long_names_are_shortened_on_the_node_only(sample):
    sample[0].title = "A very long title that will never fit on one line of the map"
    graph = paths.build(sample)

    node = graph.nodes["f1"]
    assert len(node.label) == paths.LABEL_LENGTH
    assert node.label.endswith("…")
    assert node.title == sample[0].title
    assert sample[0].title in paths.aria_label(node, graph)
    assert paths.short("  two   spaces ") == "two spaces"


def test_filters_keep_the_keys_and_the_list_of_hosts(sample):
    everything = paths.build(sample)

    urgent = paths.build(sample, minimum="urgent")
    assert {k for k, n in urgent.nodes.items() if n.kind == "problem"} == {"f1", "f2"}
    assert urgent.hosts == everything.hosts
    assert "h20" not in urgent.nodes

    domain = paths.build(sample, host="h20")
    assert set(domain.nodes) == {"h20", "f4"}
    assert domain.total == 4

    chained = paths.build(sample, chains_only=True)
    assert {k for k, n in chained.nodes.items() if n.kind == "problem"} == {"f1", "f2"}


def test_a_chain_says_how_many_of_its_problems_are_not_drawn(sample):
    graph = paths.build(sample, minimum="immediate")

    chain = graph.of_kind("chain")[0]
    assert chain.children == ["f1"]
    assert chain.chain["hidden"] == 1
    members = paths.details(graph, chain.key)["members"]
    assert [(m["id"], m["key"], m["title"]) for m in members] == [
        (1, "f1", "VPN gateway with a known flaw"),
        (2, "", "Search engine open to everyone"),
    ]
    assert members[1]["endpoint"] == "192.0.2.10:9200/tcp"


def test_only_the_most_urgent_problems_are_drawn_past_the_limit(sample):
    graph = paths.build(sample, limit=2)

    assert graph.truncated
    assert [n.key for n in graph.of_kind("problem")] == ["f1", "f2"]
    assert graph.total == 4


def test_the_path_through_a_node(sample):
    graph = paths.build(sample)
    chain = graph.of_kind("chain")[0].key

    # A problem: its service and host, its chains, and the other problems of those chains.
    assert paths.path_of(graph, "f1") == {"h10", "s10", "f1", chain, "f2", "s11"}
    # A chain: its problems with their services and host.
    assert paths.path_of(graph, chain) == {chain, "f1", "s10", "f2", "s11", "h10"}
    # A host: everything under it, and its problems' chains.
    assert paths.path_of(graph, "h10") == {"h10", "s10", "s11", "f1", "f2", "f3", chain}
    assert paths.path_of(graph, "h20") == {"h20", "f4"}


def test_the_path_follows_a_chain_one_step_only():
    host = [_asset(pk, port=pk) for pk in (1, 2, 3)]
    one, two, three = (_finding(pk, host[pk - 1], "urgent") for pk in (1, 2, 3))
    _link(one=one, two=two)
    _link("open-data-store-on-public-address", two=two, three=three)
    graph = paths.build([one, two, three])

    assert len(graph.of_kind("chain")) == 2
    assert graph.nodes["f2"].chains == 2
    near = paths.path_of(graph, "f1")
    assert "f2" in near
    assert "f3" not in near  # the second chain is two steps away from f1


def test_the_details_of_each_kind_of_node(sample):
    decision = prioritization.decide(
        exploitation="active",
        exposure="open",
        automatable=True,
        human_impact="high",
        reasons=("Exploited.", "Open.", "Automatable.", "People."),
    ).as_dict()
    sample[0].decision = {**decision, "base_priority": "urgent", **_keep(sample[0].decision)}
    sample[0].cves = [{"id": "CVE-2024-21762", "kev": True}]
    graph = paths.build(sample)
    chain = graph.of_kind("chain")[0].key

    problem = paths.details(graph, "f1")
    assert problem["kind"] == "Problem"
    assert [row["key"] for row in problem["breakdown"]] == [
        "exploitation",
        "exposure",
        "automatable",
        "human_impact",
    ]
    assert problem["base"] == "urgent"
    assert problem["chains"][0]["key"] == chain
    assert problem["cves"][0]["id"] == "CVE-2024-21762"

    host = paths.details(graph, "h10")
    assert [p.key for p in host["problems"]] == ["f1", "f2", "f3"]
    assert [s.key for s in host["services"]] == ["s10", "s11"]
    assert host["top"].key == "f1"

    assert paths.details(graph, chain)["chain"]["rule"] == RULE


def _keep(decision):
    return {"combinations": decision["combinations"]}


def test_screen_readers_hear_the_kind_the_name_the_priority_and_the_links(sample):
    graph = paths.build(sample)
    chain = graph.of_kind("chain")[0]

    assert paths.aria_label(graph.nodes["h10"], graph) == (
        "Host 192.0.2.10 · vpn.example.com: most urgent Immediate, 2 services, 3 problems"
    )
    assert paths.aria_label(graph.nodes["s11"], graph).endswith("most urgent Urgent, 1 problem")
    assert paths.aria_label(graph.nodes["f1"], graph) == (
        "Problem: VPN gateway with a known flaw, priority Immediate, in 1 chain"
    )
    assert paths.aria_label(graph.nodes["f4"], graph) == (
        "Problem: Mail domain without enforcement, priority Planned"
    )
    assert paths.aria_label(chain, graph) == (
        "Chain: Unlisted service, most urgent Immediate, raised 1 of its 2 problems"
    )


# --- The layout ---------------------------------------------------------------------------------


def _many(problems=600, per_host=5, chain_every=4):
    """A large organization: hosts of several services, and one chain for every few problems."""
    findings = []
    priorities = list(paths.PRIORITIES)
    for index in range(problems):
        host, port = divmod(index, per_host)
        third, fourth = divmod(host, 250)
        ip = f"198.51.{100 + third}.{fourth + 1}" if third < 1 else f"203.0.113.{fourth + 1}"
        asset = _asset(index + 1, ip=ip, port=8000 + port)
        findings.append(_finding(index + 1, asset, priorities[index % 4]))
    for start in range(0, problems - 1, chain_every):
        pair = findings[start : start + 2]
        if pair[0].asset.ip == pair[1].asset.ip:
            _link(a=pair[0], b=pair[1])
    findings.sort(key=lambda f: (-f.priority_rank, f.pk))
    return findings


def test_the_layout_never_overlaps_and_keeps_one_column_per_kind():
    graph = paths.build(_many(problems=240, per_host=3))

    for layer, kind in enumerate(paths.KINDS):
        column = sorted(graph.of_kind(kind), key=lambda n: n.y)
        assert column, kind
        assert {node.x for node in column} == {layout.column_x(layer)}
        for above, below in itertools.pairwise(column):
            assert below.y - above.y >= layout.NODE_H
    for service in graph.of_kind("service"):
        rows = [graph.nodes[key].y for key in service.children]
        assert min(rows) <= service.y <= max(rows)
    lowest = max(node.y for node in graph.nodes.values())
    assert graph.width == layout.column_x(3) + layout.NODE_W + layout.PAD
    assert graph.height == lowest + layout.NODE_H + layout.PAD
    assert len(graph.paths) == len(graph.edges)
    for edge in graph.paths:
        assert re.fullmatch(r"M[0-9. ]+C[0-9. ]+(H[0-9.]+)?", edge["d"]), edge


def test_a_problem_of_a_host_without_a_service_runs_flat_through_the_service_column(sample):
    graph = paths.build(sample)

    path = next(p["d"] for p in graph.paths if (p["source"], p["target"]) == ("h20", "f4"))
    assert path.endswith(f"H{layout.column_x(2)}")


def test_coordinates_are_short_and_never_in_exponent_form():
    assert layout.number(7.0) == "7"
    assert layout.number(12.34) == "12.3"
    assert layout.number(1e-7) == "0"
    assert layout.number(123456.78) == "123456.8"


def test_an_empty_map():
    graph = paths.build([])

    assert graph.nodes == {}
    assert graph.paths == []
    assert graph.height == 0


def test_six_hundred_problems_build_and_lay_out_quickly():
    findings = _many()
    start = time.perf_counter()
    graph = paths.build(findings)
    for node in graph.nodes.values():
        paths.aria_label(node, graph)
    for key in list(graph.nodes)[::25]:
        paths.path_of(graph, key)
    elapsed = time.perf_counter() - start

    assert graph.problems == 600
    assert len(graph.nodes) > 900
    assert elapsed < 2.0, elapsed


# --- The pages ------------------------------------------------------------------------------------


@pytest.fixture
def org(member):
    """Two services on one address with a chain between their problems, and a domain."""
    user, organization, _ = member()
    scope = verified_scope(organization, "192.0.2.0/24")
    domain_scope = verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    now = timezone.now()

    def asset(**fields):
        return Asset.objects.create(
            organization=organization, first_seen=now, last_seen=now, **fields
        )

    def finding(on, title, priority, **extra):
        return Finding.objects.create(
            organization=organization,
            asset=on,
            fingerprint_id=on.fingerprint_id or "domain",
            title=title,
            priority=priority,
            priority_rank=prioritization.PRIORITY_RANK[priority],
            first_seen=now,
            last_seen=now,
            **extra,
        )

    vpn = asset(scope=scope, ip="192.0.2.10", port=443, fingerprint_id="ssl-vpn-gateway")
    search = asset(scope=scope, ip="192.0.2.10", port=9200, fingerprint_id="elasticsearch")
    domain = asset(
        scope=domain_scope, kind=Asset.Kind.DOMAIN, identifier="example.com", ip=None, port=None
    )
    decision = prioritization.decide(
        exploitation="public", exposure="open", automatable=True, human_impact="medium"
    ).as_dict()
    decision.update(base_priority="urgent", priority="immediate")
    title = "VPN gateway with a known flaw"
    gateway = finding(vpn, title, "immediate", decision=decision, score=decision["score"])
    store = finding(search, "Search engine open to everyone", "urgent")
    mail = finding(domain, "Mail domain without enforcement", "planned")
    _link(gateway=gateway, store=store)
    gateway.decision["combinations"][0]["to"] = "immediate"
    store.decision["combinations"][0].update(to="urgent", raised=False)
    for item in (gateway, store):
        item.save(update_fields=["decision"])
    organization.user = user
    organization.findings_made = {"gateway": gateway, "store": store, "mail": mail}
    return organization


def _map(client, org, **params):
    client.force_login(org.user)
    return client.get(reverse("attack_paths:map", args=[org.slug]), params)


def test_the_map_draws_every_open_problem(client, org):
    response = _map(client, org)
    body = response.content.decode()

    assert response.status_code == 200
    assert 'role="graphics-document"' in body
    assert body.count('class="node ') == 8  # two hosts, two services, three problems, a chain
    label = "Problem: VPN gateway with a known flaw, priority Immediate, in 1 chain"
    assert f'aria-label="{label}"' in body
    assert "Showing 3 of 3 open problems, on 2 of 2 hosts, with 1 chain between them." in body
    assert "Choose a node" in body
    assert "Unlisted service" in body  # the chain, on the map and in the list
    # In columns, top to bottom: the order of the keyboard.
    keys = re.findall(r'data-key="([^"]+)" data-layer="(\d)"', body)
    assert [layer for _, layer in keys] == sorted(layer for _, layer in keys)


def test_the_only_script_is_the_platforms_own_pinned_by_its_hash(client, org):
    response = _map(client, org)
    body = response.content.decode()

    digest = base64.b64encode(hashlib.sha384(SCRIPT.read_bytes()).digest()).decode()
    tags = re.findall(r"<script[^>]*>", body)
    assert tags == [f'<script src="/static/js/attack-paths.js" integrity="sha384-{digest}" defer>']
    assert "<script>" not in body
    assert " style=" not in body
    assert " onclick=" not in body
    policy = response["Content-Security-Policy"]
    assert "script-src 'self'" in policy
    assert "unsafe-inline" not in policy


def test_choosing_a_node_shows_its_details_without_javascript(client, org):
    gateway = org.findings_made["gateway"]

    body = _map(client, org, node=f"f{gateway.pk}").content.decode()

    assert 'class="node node-problem prio-immediate on-path is-selected"' in body
    assert 'aria-current="true"' in body
    assert "Chosen: Problem: VPN gateway with a known flaw, priority Immediate, in 1 chain." in body
    assert "Why this priority" in body
    assert "Score <b>4</b> of 7, so <b>Urgent</b>." in body
    assert "raised from Urgent by a chain" in body
    assert reverse("remediation:detail", args=[org.slug, gateway.pk]) in body
    # Its path is lit: its service and host, its chain, and the other problem with its service.
    assert body.count(" on-path") == 6
    assert body.count('class="on-path"') == 6
    assert "prio-planned on-path" not in body


def test_the_details_of_a_node_for_the_script(client, org):
    client.force_login(org.user)
    store = org.findings_made["store"]
    url = reverse("attack_paths:node", args=[org.slug, f"f{store.pk}"])

    response = client.get(url)
    assert response.status_code == 200
    assert response[DETAILS_HEADER] == "1"
    body = response.content.decode()
    assert "<html" not in body
    assert "Search engine open to everyone" in body
    assert "Already Urgent" in body

    chain = re.search(r'data-node="(c-[^"]+)"', body).group(1)
    hidden = client.get(
        reverse("attack_paths:node", args=[org.slug, chain]), {"minimum": "immediate"}
    ).content.decode()
    assert "1 of its problems is not on this map" in hidden
    assert "(not on this map)" in hidden
    assert "Most urgent: Immediate" in hidden
    assert "It raised the priority of 1 of its problems on this map." in hidden
    assert f"Rule <code>{RULE}</code>" in hidden


@pytest.mark.parametrize("key", ["f999999", "x1", "c-", "h0", "<script>", "f1;drop"])
def test_an_unknown_node_is_not_found(client, org, key):
    client.force_login(org.user)

    response = client.get(reverse("attack_paths:node", args=[org.slug, key]))

    assert response.status_code == 404
    page = _map(client, org, node=key).content.decode()
    assert "is-selected" not in page
    assert "Choose a node" in page


def test_a_host_and_a_service_explain_their_priority(client, org):
    client.force_login(org.user)
    gateway = org.findings_made["gateway"]
    mail = org.findings_made["mail"]
    body = _map(client, org).content.decode()
    host = re.search(r'data-key="(h\d+)"[^>]*aria-label="Host 192\.0\.2\.10', body).group(1)

    shown = client.get(reverse("attack_paths:node", args=[org.slug, host])).content.decode()
    assert "Most urgent: Immediate" in shown
    assert "2 open problems on 2 services" in shown
    assert "A host takes the priority of its most urgent problem." in shown

    service = client.get(
        reverse("attack_paths:node", args=[org.slug, f"s{gateway.asset_id}"])
    ).content.decode()
    assert reverse("inventory:asset", args=[org.slug, gateway.asset_id]) in service

    domain = client.get(
        reverse("attack_paths:node", args=[org.slug, f"h{mail.asset_id}"])
    ).content.decode()
    assert reverse("inventory:asset", args=[org.slug, mail.asset_id]) in domain


def test_the_filters(client, org):
    urgent = _map(client, org, minimum="urgent").content.decode()
    assert urgent.count("node-problem") == 2
    assert "Clear the filters" in urgent

    chains = _map(client, org, chains="1").content.decode()
    assert chains.count("node-problem") == 2

    mail = org.findings_made["mail"]
    domain = _map(client, org, host=f"h{mail.asset_id}").content.decode()
    assert domain.count("node-problem") == 1

    # Values the page never offers fall back to everything.
    odd = _map(client, org, minimum="critical", host="h999999").content.decode()
    assert odd.count("node-problem") == 3
    assert 'option value="monitor" selected' in odd

    none = _map(client, org, minimum="immediate", chains="1", host=f"h{mail.asset_id}")
    assert "No problem matches these filters." in none.content.decode()
    assert b"<script" not in none.content


def test_closed_accepted_and_unverified_problems_are_not_drawn(client, org):
    gateway, store = org.findings_made["gateway"], org.findings_made["store"]
    Finding.objects.filter(pk=gateway.pk).update(status=Finding.Status.MITIGATED)
    Finding.objects.filter(pk=store.pk).update(status=Finding.Status.ACCEPTED)
    # The domain's scope is gone, so the platform no longer shows anything about it (ADR 0001).
    Scope.objects.filter(organization=org, kind=Scope.Kind.DOMAIN).delete()

    body = _map(client, org).content.decode()

    assert body.count("node-problem") == 1  # a mitigated problem is still open
    drawing = body.split('role="graphics-document"', 1)[1].split("</svg>", 1)[0]
    assert "Search engine open to everyone" not in drawing
    assert "Mail domain without enforcement" not in body
    # The chain is drawn for its one open problem, and says the other is not on the map.
    assert "in 1 chain" in drawing


def test_nothing_to_draw(client, member):
    user, organization, _ = member()
    client.force_login(user)

    body = client.get(reverse("attack_paths:map", args=[organization.slug])).content.decode()

    assert "No open problems, so there is nothing to draw." in body
    assert 'role="graphics-document"' not in body
    assert "attack-paths.js" not in body


def test_a_viewer_sees_the_map(client, org, make_user):
    viewer = make_user()
    Membership.objects.create(user=viewer, organization=org, role=Membership.Role.VIEWER)
    client.force_login(viewer)

    assert client.get(reverse("attack_paths:map", args=[org.slug])).status_code == 200


def test_another_organization_is_never_drawn_or_explained(client, org, member, make_user):
    _, other, _ = member()
    scope = verified_scope(other, "198.51.100.0/24")
    now = timezone.now()
    asset = Asset.objects.create(
        organization=other, scope=scope, ip="198.51.100.7", port=22, first_seen=now, last_seen=now
    )
    secret = Finding.objects.create(
        organization=other,
        asset=asset,
        fingerprint_id="ssh",
        title="Another organization's problem",
        priority="immediate",
        priority_rank=4,
        first_seen=now,
        last_seen=now,
    )
    client.force_login(org.user)

    # Its map is closed to people outside it.
    assert client.get(reverse("attack_paths:map", args=[other.slug])).status_code in (403, 404)
    assert client.get(
        reverse("attack_paths:node", args=[other.slug, f"f{secret.pk}"])
    ).status_code in (403, 404)
    # Its keys mean nothing on this organization's map.
    page = _map(client, org, node=f"f{secret.pk}").content.decode()
    assert "Another organization" not in page
    assert (
        client.get(reverse("attack_paths:node", args=[org.slug, f"f{secret.pk}"])).status_code
        == 404
    )
    assert (
        client.get(reverse("attack_paths:node", args=[org.slug, f"h{asset.pk}"])).status_code == 404
    )


def test_people_who_are_not_signed_in_are_sent_to_sign_in(client, org):
    response = client.get(reverse("attack_paths:node", args=[org.slug, "f1"]))

    assert response.status_code == 302
    assert DETAILS_HEADER not in response


def test_the_menu_links_to_the_map(client, org):
    client.force_login(org.user)
    labels = [item[0] for _, items in navigation.SECTIONS for item in items]
    assert labels.index("Attack paths") == labels.index("Problems to fix") + 1

    body = _map(client, org).content.decode()
    link = reverse("attack_paths:map", args=[org.slug])
    assert f'href="{link}" aria-current="page"' in body


def test_six_hundred_problems_on_one_page(client, member):
    """A large organization: the most urgent 600 of 620 problems, drawn in one page."""
    user, organization, _ = member()
    scope = verified_scope(organization, "198.51.100.0/24")
    now = timezone.now()
    assets = Asset.objects.bulk_create(
        Asset(
            organization=organization,
            scope=scope,
            ip=f"198.51.100.{index // 5 + 1}",
            port=8000 + index % 5,
            first_seen=now,
            last_seen=now,
        )
        for index in range(620)
    )
    priorities = list(paths.PRIORITIES)
    Finding.objects.bulk_create(
        Finding(
            organization=organization,
            asset=asset,
            fingerprint_id="web",
            title=f"Problem {index}",
            priority=priorities[index % 4],
            priority_rank=prioritization.PRIORITY_RANK[priorities[index % 4]],
            first_seen=now,
            last_seen=now,
        )
        for index, asset in enumerate(assets)
    )
    client.force_login(user)

    start = time.perf_counter()
    response = client.get(reverse("attack_paths:map", args=[organization.slug]))
    elapsed = time.perf_counter() - start

    body = response.content.decode()
    assert body.count("node-problem") == 600
    assert "Showing 600 of 620 open problems" in body
    assert "Only the 600 most urgent are drawn" in body
    assert elapsed < 8.0, elapsed


def test_the_training_organization_has_chains_to_draw(client, make_user):
    user = make_user()
    call_command("load_training_data", username=user.username, history=True)
    organization = Organization.objects.get(slug="saltmarsh-logistics-training")
    client.force_login(user)

    body = client.get(reverse("attack_paths:map", args=[organization.slug])).content.decode()

    chains = re.findall(r'aria-label="(Chain: [^"]+)"', body)
    assert len(chains) >= 10
    # Problems of one host that make each other worse, and facts of one problem that add up.
    unlisted = "Chain: A service nobody listed, on a host with a known risk, most urgent Immediate"
    assert any(chain.startswith(unlisted + ", raised ") for chain in chains)
    bucket = "Chain: A public bucket that anyone can also write to, most urgent Immediate"
    assert f"{bucket}, raised 1 of its 1 problem" in chains


# --- The script and its hash ---------------------------------------------------------------------


def test_the_script_tag_carries_the_files_hash():
    rendered = Template('{% load scripts %}{% script "js/attack-paths.js" %}').render(Context())

    digest = base64.b64encode(hashlib.sha384(SCRIPT.read_bytes()).digest()).decode()
    assert rendered == (
        f'<script src="/static/js/attack-paths.js" integrity="sha384-{digest}" defer></script>'
    )


def test_the_hash_follows_the_file(tmp_path):
    folder = tmp_path / "static"
    (folder / "js").mkdir(parents=True)
    script = folder / "js" / "check.js"
    script.write_bytes(b"one();\n")
    with override_settings(STATICFILES_DIRS=[folder]):
        first = scripts.integrity("js/check.js")
        script.write_bytes(b"two();\n")
        stamp = script.stat().st_mtime_ns + 1_000_000
        os.utime(script, ns=(stamp, stamp))
        second = scripts.integrity("js/check.js")
    assert first == "sha384-" + base64.b64encode(hashlib.sha384(b"one();\n").digest()).decode()
    assert second == "sha384-" + base64.b64encode(hashlib.sha384(b"two();\n").digest()).decode()


def test_the_hash_of_a_collected_file(monkeypatch):
    """In a container the file may only exist where collectstatic put it."""

    class Storage:
        def open(self, path):
            return io.BytesIO(b"collected();\n")

    monkeypatch.setattr(scripts.finders, "find", lambda path: None)
    monkeypatch.setattr(scripts, "staticfiles_storage", Storage())
    scripts._digest.cache_clear()

    value = scripts.integrity("js/collected.js")

    expected = base64.b64encode(hashlib.sha384(b"collected();\n").digest()).decode()
    assert value == "sha384-" + expected


def test_the_script_reaches_nothing_but_the_platform():
    source = SCRIPT.read_text(encoding="utf-8")

    assert "http://" not in source
    assert "https://" not in source
    assert "eval(" not in source
    assert "new Function" not in source
    assert 'setAttribute("style"' not in source
    assert "X-Attack-Path-Details" in source  # it checks the answer is the details it asked for


def test_the_stylesheet_uses_the_sizes_of_the_layout():
    styles = STYLES.read_text(encoding="utf-8")

    sizes = re.search(
        r"--node-w: (\d+)px; --column-gap: (\d+)px; --map-pad: (\d+)px;", styles
    ).groups()
    assert tuple(map(int, sizes)) == (layout.NODE_W, layout.COLUMN_GAP, layout.PAD)
    # Side by side only when the drawing, a scroll bar, the gap and the details all fit.
    wide = int(re.search(r"@container \(min-width: (\d+)px\)", styles).group(1))
    panel = int(re.search(r"minmax\(0, max-content\) (\d+)px", styles).group(1))
    drawing = layout.column_x(3) + layout.NODE_W + layout.PAD
    assert wide >= drawing + 2 + 18 + 16 + panel
