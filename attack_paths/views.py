"""The attack path map and the details of one node (ADR 0017).

Every node is a link the server answers, so the map works without JavaScript; the page's script
only saves a reload by asking for the details of a node (``node_details``).
"""

from __future__ import annotations

from django.http import Http404
from django.shortcuts import render
from django.views.decorators.http import require_GET

from orgs.access import org_member_required
from remediation.models import Finding
from remediation.services import ranked
from remediation.views import visible_findings

from . import doors, layout
from . import graph as paths

DETAILS_HEADER = "X-Attack-Path-Details"


def _filters(request) -> dict:
    minimum = request.GET.get("minimum", "monitor")
    return {
        "minimum": minimum if minimum in paths.PRIORITIES else "monitor",
        "host": request.GET.get("host", "")[:24],
        "chains_only": request.GET.get("chains") == "1",
    }


def _graph(organization, filters: dict):
    findings = ranked(visible_findings(organization).filter(status__in=Finding.ACTIVE_STATUSES))
    graph = paths.build(findings, **filters)
    if filters["host"] and filters["host"] not in dict(graph.hosts):
        filters["host"] = ""
        graph = paths.build(findings, **filters)
    return graph


def _node(graph, key: str):
    if not paths.KEY.match(key or "") or key not in graph.nodes:
        return None
    return graph.nodes[key]


def _query(request) -> str:
    """The filters of the request, for links that keep them."""
    query = request.GET.copy()
    query.pop("node", None)
    return query.urlencode()


@require_GET
@org_member_required()
def ransomware_doors(request):
    organization = request.organization
    findings = ranked(visible_findings(organization).filter(status__in=Finding.ACTIVE_STATUSES))
    return render(
        request,
        "attack_paths/doors.html",
        {"organization": organization, **doors.build(findings)},
    )


@require_GET
@org_member_required()
def attack_map(request):
    organization = request.organization
    filters = _filters(request)
    graph = _graph(organization, filters)
    selected = _node(graph, request.GET.get("node", ""))
    # In columns, top to bottom: the order the keyboard follows (R16.2).
    ordered = sorted(graph.nodes.values(), key=lambda n: (n.layer, n.y, n.key))
    for node in ordered:
        node.aria = paths.aria_label(node, graph)
    chains = sorted(graph.of_kind("chain"), key=lambda c: (-c.rank, c.title, c.key))
    return render(
        request,
        "attack_paths/map.html",
        {
            "organization": organization,
            "graph": graph,
            "nodes": ordered,
            "chain_rows": [
                {"chain": chain, "problems": [graph.nodes[key] for key in chain.children]}
                for chain in chains
            ],
            "counts": {
                "problems": graph.problems,
                "total": graph.total,
                "hosts": len(graph.of_kind("host")),
                "all_hosts": len(graph.hosts),
                "chains": len(chains),
            },
            "filters": filters,
            "priorities": paths.PRIORITIES,
            "query": _query(request),
            "node_w": layout.NODE_W,
            "node_h": layout.NODE_H,
            "selected": selected.key if selected else "",
            "selected_label": selected.aria if selected else "",
            "path": paths.path_of(graph, selected.key) if selected else set(),
            "details": paths.details(graph, selected.key) if selected else None,
        },
    )


@require_GET
@org_member_required()
def node_details(request, key):
    """The details panel of one node, for the page's script. The same filters as the map, so a
    chain says how many of its problems they hide."""
    organization = request.organization
    graph = _graph(organization, _filters(request))
    node = _node(graph, key)
    if node is None:
        raise Http404("No such node on this map.")
    response = render(
        request,
        "attack_paths/_details.html",
        {
            "organization": organization,
            "details": paths.details(graph, node.key),
            "query": _query(request),
        },
    )
    response[DETAILS_HEADER] = "1"
    return response
