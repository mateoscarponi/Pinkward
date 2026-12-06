# ADR 0017: Attack path map

- **Status:** accepted
- **Date:** 2026-12-06

## Context

The prioritisation engine already finds exposure chains: the rules in
`knowledge/combinations.yaml` raise problems that make each other worse, such as an administration
panel on a host with an exploited flaw (ADR 0003). Each problem's page lists its chains, one problem
at a time. With dozens of hosts and hundreds of problems, a team cannot see how they connect: which
host carries the most urgent problems, on which services, and which chains join them.

A graph library would draw it, but the application's pages run under a strict Content Security
Policy that allows only the platform's own scripts, and the application has no front-end
dependencies (D8.6). A script from a CDN, or a third-party library that is not pinned, would break
both.

## Decision

### 1. Four columns, read from stored decisions

| Column | A node is |
|--------|-----------|
| **Host** | An address, or a named asset such as a domain, a host name or a storage bucket |
| **Service** | An address and a port on that host |
| **Problem** | An open finding (open or mitigated), with the priority the explainable model gave it |
| **Chain** | A combination rule that matched problems of one host, or facts of one problem |

The map shows the organization's open, visible findings (ADR 0001) in the platform's order.
Priorities and chains are read from each finding's stored decision: the map adds no decision and
collects nothing, so it always says what the problem pages say. A host, service or chain takes the
priority of its most urgent problem; a chain also says how many of its problems it raised, because
a chain can join a problem that was already that urgent.

Filters choose the priority ("Urgent and more urgent"), one host, or only problems in a chain.
At most 600 problems are drawn, the most urgent first, and the page says how many the filters or
the limit hide. Node keys stay the same across filters (`h` and `s` with an asset's number, `f`
with a finding's, `c-` with a rule and its findings), so a link to a node still works after a
filter changes, as long as the node is drawn.

### 2. Drawn on the server

The layout is a layered drawing (R16.5) computed in `attack_paths/layout.py`. The first three
columns form a forest: each problem gets a row of its own, grouped by host and service, and each
service and host sits in the middle of its own rows, so those lines never cross. A chain sits at
the average height of its problems (the barycentre heuristic), pushed down only as far as needed to
avoid another chain. Everything is linear in the number of nodes and edges, apart from sorting;
hosts are ordered by priority, then by number of problems, then by address.

The template draws the SVG. Every node is a link to the same page with `?node=`, which the server
answers with the node's details and its path lit, so the map works without JavaScript. The path
through a node is its host and service, the problems under it, their chains, and the other problems
of those chains with their service and host: one step, so two chains that share a problem do not
pull in each other's problems.

### 3. The platform's own script, pinned by its hash

`static/js/attack-paths.js` is the platform's own code, with no dependencies. The `{% script %}`
tag (`core/templatetags/scripts.py`) serves it from the platform itself with its SHA-384 as
Subresource Integrity, computed from the file, and `defer` (R16.1). There is no inline code, no
third-party code and no CDN, and the Content Security Policy does not change (R16.6).

The script makes the map one stop in the tab order (roving tabindex, R16.2): the arrow keys move
within a column and to the linked node in the next one, Home and End go to the ends of a column,
Enter or Space chooses a node, Escape clears it, and + and − zoom. Hovering or focusing a node
lights its path. Choosing a node asks `attack-paths/node/<key>/` for its details, with the same
filters; the answer is a fragment that carries an `X-Attack-Path-Details` header, and anything else
(a sign-in page after the session ends, an error) makes the script open the node's link instead.
The address keeps `?node=`, so a reload or a shared link shows the same node.

### 4. Accessible, in the palette's tones

- The drawing has the `graphics-document` role with the description "attack path map" (R16.3) and
  points to the keyboard help. Each node is a link whose name says its kind, name, priority and
  links ("Problem: VPN or remote-access gateway, priority Immediate, in 2 chains"); a status line
  announces the chosen node.
- Colour is never the only signal (R16.4, 1.4.1): the second line of every node names its priority.
  The tones are those of `docs/colors.md`: red acts now (Immediate), amber soon (Urgent), blue is
  planned and grey is to keep an eye on (Monitor). The focus ring is 3 px of Sky 600 (2.4.7); the
  chosen node has a dark outline.
- The chains are also a table, *The chains as a list*, under the map.

### 5. Measured

With 600 problems drawn (an organization in documentation ranges, 1,460 nodes and lines each,
chains given to the first two problems of every host), the local server answered in about 0.2 s
and the page was ready in 0.25 s. Hovering a node took 1.3 ms, one arrow key 1.9 ms, choosing a
node 16 ms, and its details came back in 94 ms. After the prioritisation engine recomputed that
organization's chains (357), the page held 1,687 nodes and 1,800 lines and was ready in 0.41 to
0.47 s. Tests build and lay out 600 problems in under two seconds and draw a page of 620.

## Security limits

- **Tenants.** Both views go through `org_member_required`. A key is matched against a strict
  pattern and looked up only in the organization's own graph, so another organization's key is not
  found (404) and is ignored on the map. A viewer can see the map; it changes nothing.
- **Only what the owner verified.** Findings outside a verified scope or a connected cloud account
  (ADR 0001), and closed or accepted findings, are never drawn.
- **Nothing reaches out.** Drawing the map makes no network request, and it scans, tests and looks
  up nothing: it reads stored decisions.
- **Script integrity.** The script's hash pins the bytes the page was made with; changes of style
  happen only through SVG attributes and one CSS custom property set from the script (`--map-scale`),
  never through inline styles. The details are written by the server with auto-escaping and placed
  through a `template` element; the script checks the answer's header and that it was not
  redirected.
- **Size.** At most 600 problems are drawn, about 1.4 MB of HTML at the limit.

## What stays out

- **Generating attack graphs**: lateral movement, internal networks, credentials or reachability
  between hosts. The platform sees only what is exposed in verified scopes, and draws no path it
  cannot see.
- New chain rules: chains come only from `knowledge/combinations.yaml`.
- Third-party graph libraries and CDNs: a four-column layered drawing does not need them, and each
  would add code to review and pin.
- Free or force-directed layouts, dragging nodes, editing the graph and exporting images.
- Paths across organizations; a view of several organizations is ADR 0019's.

## Consequences

- This is the application's first script. `base.html` gains a `scripts` block, and any later script
  must come through `{% script %}`, pinned by its hash.
- The sizes of the layout are repeated in `static/css/app.css` for the sticky column headers; a test
  keeps them equal.
- The training organization's chains appear on its map with no new recordings: the map reads what
  the training data already holds.
