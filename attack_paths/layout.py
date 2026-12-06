"""Where each node of the attack path map goes (ADR 0017).

A layered drawing (R16.5) with one column per kind of node, computed on the server, so the page
draws without JavaScript and the layout can be tested. The first three columns form a forest (a
host owns its services, a service its problems): each problem gets a row of its own, grouped by
host and service, and every service and host sits in the middle of its own rows, so those lines
never cross. A chain sits at the average height of its problems (the barycentre of layered
drawing), pushed down only as far as needed so that no two chains overlap. Everything is linear in
the number of nodes and edges, apart from sorting.
"""

from __future__ import annotations

# The sizes are repeated in static/css/app.css (.paths-scroll), and a test keeps them equal.
NODE_W = 184
NODE_H = 38
COLUMN_GAP = 40
ROW = 46
BLOCK_GAP = 16
PAD = 8


def column_x(layer: int) -> int:
    return PAD + layer * (NODE_W + COLUMN_GAP)


def number(value: float) -> str:
    """A coordinate for an SVG attribute: at most one decimal, never in exponent form."""
    return f"{value:.1f}".rstrip("0").rstrip(".")


def _problems(host, nodes) -> int:
    return sum(
        len(nodes[key].children) if nodes[key].kind == "service" else 1 for key in host.children
    )


def place(graph) -> None:
    """Set every node's ``x`` and ``y``, the drawing's size and each edge's path."""
    nodes = graph.nodes
    hosts = sorted(
        graph.of_kind("host"), key=lambda h: (-h.rank, -_problems(h, nodes), h.order, h.key)
    )
    y = PAD
    for host in hosts:
        top = y
        services = sorted(
            (nodes[key] for key in host.children if nodes[key].kind == "service"),
            key=lambda s: (-s.rank, s.asset.port or 0, s.key),
        )
        direct = [nodes[key] for key in host.children if nodes[key].kind == "problem"]
        for service in services:
            first = y
            for key in service.children:
                nodes[key].x, nodes[key].y = column_x(2), y
                y += ROW
            service.x, service.y = column_x(1), (first + y - ROW) / 2
        for problem in direct:
            problem.x, problem.y = column_x(2), y
            y += ROW
        host.x, host.y = column_x(0), (top + y - ROW) / 2
        y += BLOCK_GAP
    bottom = y - BLOCK_GAP - ROW + NODE_H if hosts else 0

    chains = graph.of_kind("chain")
    for chain in chains:
        chain.y = sum(nodes[key].y for key in chain.children) / len(chain.children)
    last = None
    for chain in sorted(chains, key=lambda c: (c.y, c.key)):
        if last is not None and chain.y < last + ROW:
            chain.y = last + ROW
        chain.x = column_x(3)
        last = chain.y
    if last is not None:
        bottom = max(bottom, last + NODE_H)

    graph.width = column_x(3) + NODE_W + PAD
    graph.height = bottom + PAD if nodes else 0
    graph.paths = [
        {"source": source, "target": target, "d": path(nodes[source], nodes[target])}
        for source, target in graph.edges
    ]


def path(a, b) -> str:
    """A curve from the right side of ``a`` to the left side of ``b``. An edge from a host
    straight to a problem (a named asset, which has no service) runs flat through the service
    column at the problem's height, where nothing is drawn."""
    x1, y1 = a.x + NODE_W, a.y + NODE_H / 2
    x2, y2 = b.x, b.y + NODE_H / 2
    tail = ""
    if b.layer - a.layer > 1:
        tail = f"H{number(x2)}"
        x2 = column_x(a.layer + 1)
    middle = (x1 + x2) / 2
    return (
        f"M{number(x1)} {number(y1)}C{number(middle)} {number(y1)} {number(middle)} "
        f"{number(y2)} {number(x2)} {number(y2)}{tail}"
    )
