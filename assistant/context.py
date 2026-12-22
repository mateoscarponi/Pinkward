"""The numbered sources a draft is written from (ADR 0013).

Only two kinds of facts: the finding's knowledge entry (what it is and its plan, with the
change's values filled in) and the explanation of its priority (the rule, the inputs and their
points, KEV and EPSS, and the chains of ``knowledge/combinations.yaml``), with what the inventory
detected. No banner, no free text typed by a person and no other finding is ever a source.

One text in "what the inventory detected" is written outside: the product and the version a
service gives of itself. For a web service the tests do not recognize, the product is the page's
own title, so whoever runs that page chooses it. That text stands between « and », the model is
told that it is data and never an instruction, the checks never let it vouch for a command or an
address (``assistant.checks``), and it is left out when it reads like one.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from knowledge.registry import definition
from remediation import prioritization

PRIORITY_LABELS = {
    "immediate": "Immediate",
    "urgent": "Urgent",
    "planned": "Planned",
    "monitor": "Monitor",
}


@dataclass(frozen=True)
class Source:
    id: str
    kind: str  # knowledge, detected, change, step, priority, weaknesses, chain
    title: str
    location: str
    text: str

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Detected:
    """What the inventory recorded about the finding's asset."""

    endpoint: str
    kind: str = "service"
    address: str = ""
    protocol: str = ""
    vendor: str = ""
    product: str = ""
    version: str = ""
    port: int | None = None
    transport: str = "tcp"
    hostname: str = ""


@dataclass
class Context:
    title: str
    priority: str
    score: int
    sources: list[Source]
    references: list[dict]
    steps: list[str]  # ids of the knowledge base's steps, in their order
    detected: str = ""
    change: str = ""
    priority_source: str = ""
    weaknesses: str = ""
    chains: list[str] = field(default_factory=list)
    facts: dict = field(default_factory=dict)
    basis: dict = field(default_factory=dict)

    @property
    def primary(self) -> str:
        """The source of the knowledge entry's first step: its primary fix."""
        return self.steps[0] if self.steps else ""

    @property
    def priority_label(self) -> str:
        return PRIORITY_LABELS.get(self.priority, self.priority.capitalize())

    def by_id(self) -> dict[str, Source]:
        return {source.id: source for source in self.sources}


def entry_location(entry) -> str:
    if entry is None:
        return "knowledge base"
    if getattr(entry, "is_change", False):
        detail = f"{entry.id}, {entry.check}" if entry.check else entry.id
        return f"knowledge/changes.yaml ({detail})"
    return f"knowledge/fingerprints/{entry.pack}/{entry.id}.yaml"


def _plain(text: str) -> str:
    return " ".join(str(text).split())


def _sentence(text: str) -> str:
    text = _plain(text)
    return text if not text or text[-1] in ".!?:" else f"{text}."


LEFT_OUT = "left out, because the service's own text reads like a command or a web address"


def outside(value: str) -> str:
    """Text written outside, ready to be shown: on one line, without the marks that set it apart,
    and empty when it reads like a command, a weakness identifier or a web address."""
    from .checks import reads_like_an_order

    value = _plain(str(value).replace("«", " ").replace("»", " "))
    return "" if reads_like_an_order(value) else value


def _said(label: str, value: str) -> str:
    """One value a service gave of itself, marked as text from outside."""
    if not _plain(value):
        return ""
    shown = outside(value)
    return f"{label} (text from outside): «{shown}»." if shown else f"{label}: {LEFT_OUT}."


def detected_text(asset: Detected, usual_ports: tuple[int, ...] = ()) -> str:
    if asset.kind != "service":
        return f"Asset: {asset.endpoint} ({asset.kind})."
    parts = [f"Address and port: {asset.endpoint}."]
    if asset.protocol:
        parts.append(f"Protocol: {asset.protocol}.")
    product = " ".join(part for part in (asset.vendor, asset.product) if part)
    parts += [said for said in (_said("Product", product), _said("Version", asset.version)) if said]
    if asset.hostname:
        parts.append(f"Host name: {asset.hostname}.")
    if usual_ports and asset.port and asset.port not in usual_ports:
        usual = ", ".join(str(port) for port in usual_ports)
        parts.append(
            f"The usual port for this kind of service is {usual}; this one answers on "
            f"{asset.transport.upper()} {asset.port}."
        )
    return " ".join(parts)


def priority_text(priority: str, score: int, decision: dict) -> str:
    label = PRIORITY_LABELS.get(priority, priority)
    parts = [f"Priority {label}, score {score} of 7."]
    if decision.get("rule"):
        parts.append(f"Rule: {_sentence(decision['rule'])}")
    for row in prioritization.breakdown(decision):
        reason = f" {_sentence(row['reason'])}" if row["reason"] else ""
        parts.append(
            f"{row['name']}: {row['value']} ({row['points']} of {row['maximum']} points).{reason}"
        )
    base = decision.get("base_priority")
    if base and base != priority:
        parts.append(
            f"The model gave {PRIORITY_LABELS.get(base, base)}; a chain of problems raised it to "
            f"{label}."
        )
    return " ".join(parts)


def weaknesses_text(cves: list[dict], actions: dict[str, str]) -> str:
    parts = []
    for cve in cves:
        notes = []
        if cve.get("kev"):
            due = f", due {cve['kev_due']}" if cve.get("kev_due") else ""
            notes.append(f"listed in CISA's KEV catalogue: attackers already use it{due}")
        else:
            notes.append("not in CISA's KEV catalogue")
        if cve.get("epss") is not None:
            notes.append(f"EPSS {float(cve['epss']):.4f}")
        parts.append(f"{cve['id']} ({'; '.join(notes)}).")
        if actions.get(cve["id"]):
            parts.append(f"Required action for {cve['id']} (CISA): {_sentence(actions[cve['id']])}")
    parts.append(
        "A passive view cannot see every version: the vendor's advisory says which versions are "
        "affected."
    )
    return " ".join(parts)


def compose(
    *,
    title: str,
    priority: str,
    score: int,
    entry,
    steps: list[tuple[str, str]],
    asset: Detected,
    decision: dict,
    change: dict | None = None,
    cves: list[dict] | None = None,
    kev_actions: dict[str, str] | None = None,
    fingerprint_id: str = "",
) -> Context:
    """The sources of one finding, from facts already gathered (no database access)."""
    sources: list[Source] = []

    def add(kind: str, source_title: str, location: str, text: str) -> str:
        source_id = f"S{len(sources) + 1}"
        sources.append(Source(source_id, kind, source_title, location, _plain(text)))
        return source_id

    location = entry_location(entry)
    usual_ports = tuple(getattr(entry, "ports", ()) or ())
    if entry is not None:
        add("knowledge", f"What it is: {entry.name}", f"{location}, summary", entry.summary)
    detected = add(
        "detected",
        "What was detected",
        "Inventory: the asset's record",
        detected_text(asset, usual_ports),
    )
    change = change or {}
    change_id = ""
    if change.get("text"):
        when = str(change.get("detected_at", ""))[:10]
        change_id = add(
            "change",
            "What changed",
            f"Surface monitoring{', ' + when if when else ''}",
            change["text"],
        )
    step_ids = [
        add(
            "step",
            f"Step {number}: {_plain(step_title)}",
            f"{location}, remediation step {number}",
            f"{_sentence(step_title)} {detail}",
        )
        for number, (step_title, detail) in enumerate(steps, start=1)
    ]
    priority_id = add(
        "priority",
        "Why it has this priority",
        "The explanation of the priority (ADR 0003)",
        priority_text(priority, score, decision),
    )
    cves = list(cves or [])
    weaknesses = ""
    if cves:
        weaknesses = add(
            "weaknesses",
            "Known weaknesses that may apply",
            "The finding's weaknesses: CISA KEV and FIRST EPSS, synced daily",
            weaknesses_text(cves, kev_actions or {}),
        )
    chains = []
    for chain in decision.get("combinations") or []:
        result = (
            f"It raises {PRIORITY_LABELS.get(chain.get('from'), chain.get('from'))} to "
            f"{PRIORITY_LABELS.get(chain.get('to'), chain.get('to'))}."
            if chain.get("raised")
            else f"The finding is already {PRIORITY_LABELS.get(chain.get('from'), '')}."
        )
        chains.append(
            add(
                "chain",
                f"Chain: {chain.get('name', '')}",
                f"knowledge/combinations.yaml ({chain.get('rule', '')})",
                f"{_sentence(chain.get('explanation', ''))} {result}",
            )
        )
    references = [
        {"title": reference.title, "url": reference.url}
        for reference in (getattr(entry, "references", ()) or ())
    ]
    return Context(
        title=title,
        priority=priority,
        score=score,
        sources=sources,
        references=references,
        steps=step_ids,
        detected=detected,
        change=change_id,
        priority_source=priority_id,
        weaknesses=weaknesses,
        chains=chains,
        facts={
            "kind": asset.kind,
            "endpoint": asset.endpoint,
            "address": asset.address,
            "product": outside(" ".join(p for p in (asset.vendor, asset.product) if p)),
            "version": outside(asset.version),
            "port": asset.port,
            "transport": asset.transport,
            "usual_ports": list(usual_ports),
            "kev": [cve["id"] for cve in cves if cve.get("kev")],
            "actions": dict(kev_actions or {}),
            "rows": prioritization.breakdown(decision),
        },
        basis={
            "fingerprint_id": fingerprint_id,
            "priority": priority,
            "score": score,
            "rule": decision.get("rule", ""),
        },
    )


def build(finding) -> Context:
    """The sources of a stored finding."""
    from vulns.models import KevEntry

    entry = definition(finding.fingerprint_id)
    asset = finding.asset
    steps = [(step.title, step.detail) for step in finding.steps.order_by("order")]
    if not steps and entry is not None and not getattr(entry, "is_change", False):
        steps = [(step.title, step.detail) for step in entry.remediation]
    # The most likely to apply come first; the rest would only make the question longer.
    cves = list(finding.cves or [])[:8]
    kev = [cve["id"] for cve in cves if cve.get("kev")]
    actions = dict(
        KevEntry.objects.filter(cve_id__in=kev)
        .exclude(required_action="")
        .values_list("cve_id", "required_action")
    )
    return compose(
        title=finding.title,
        priority=finding.priority,
        score=finding.score,
        entry=entry,
        steps=steps,
        asset=Detected(
            endpoint=asset.endpoint,
            kind=asset.kind,
            address=asset.ip or asset.hostname or "",
            protocol=asset.protocol,
            vendor=asset.vendor,
            product=asset.product,
            version=asset.version,
            port=asset.port,
            transport=asset.transport,
            hostname=asset.hostname,
        ),
        decision=finding.decision or {},
        change=finding.change or {},
        cves=cves,
        kev_actions=actions,
        fingerprint_id=finding.fingerprint_id,
    )
