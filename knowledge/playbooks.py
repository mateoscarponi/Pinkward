"""What to do when attackers use a flaw of a gateway (``playbooks.yaml``, R33)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from functools import lru_cache
from pathlib import Path

import yaml

from .products import get_products, identify
from .schema import FINGERPRINT_ID, SchemaError

PATH = Path(__file__).resolve().parent / "playbooks.yaml"
# The problems whose device stands between the internet and the network.
GATEWAYS = frozenset({"ssl-vpn-gateway", "firewall-management"})
PHASES = {
    "close": "Close the door",
    "patch": "Update",
    "sessions": "End open sessions",
    "secrets": "Change passwords and keys",
    "look": "Was somebody inside?",
}
STALE_AFTER = timedelta(days=120)
_KEYS = {"id", "products", "reviewed", "advisory", "steps"}
_STEP = {"phase", "title", "detail", "source"}


@dataclass(frozen=True)
class Step:
    phase: str
    title: str
    detail: str
    source: str
    commands: tuple[str, ...] = ()

    @property
    def phase_label(self) -> str:
        return PHASES[self.phase]


@dataclass(frozen=True)
class Playbook:
    id: str
    products: tuple[str, ...]
    reviewed: date
    advisory: dict[str, str]
    steps: tuple[Step, ...]

    def is_stale(self, today: date) -> bool:
        return today - self.reviewed > STALE_AFTER


def load(path: Path = PATH) -> tuple[Playbook, ...]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"playbooks"}:
        raise SchemaError("playbooks.yaml: playbooks and nothing else")
    found, taken = [], set()
    for item in data["playbooks"]:
        name = f"playbooks.yaml: {item.get('id')}"
        if set(item) != _KEYS or not FINGERPRINT_ID.match(str(item["id"])):
            raise SchemaError(f"{name}: wrong keys")
        products = set(item["products"])
        if any(get_products().get(p) is None for p in products) or products & taken:
            raise SchemaError(f"{name}: unknown or repeated products")
        taken |= products
        steps = []
        for step in item["steps"]:
            if set(step) - {"commands"} != _STEP or step["phase"] not in PHASES:
                raise SchemaError(f"{name}: wrong step")
            if not str(step["source"]).startswith("https://"):
                raise SchemaError(f"{name}: every step cites an https page")
            steps.append(
                Step(
                    phase=step["phase"],
                    title=step["title"],
                    detail=" ".join(step["detail"].split()),
                    source=step["source"],
                    commands=tuple(step.get("commands", ())),
                )
            )
        if "look" not in {step.phase for step in steps}:
            raise SchemaError(f"{name}: a playbook always asks whether somebody was inside")
        if set(item["advisory"]) != {"title", "url"}:
            raise SchemaError(f"{name}: the maker's advisories need a title and a url")
        found.append(
            Playbook(
                id=item["id"],
                products=tuple(item["products"]),
                reviewed=date.fromisoformat(item["reviewed"]),
                advisory=item["advisory"],
                steps=tuple(steps),
            )
        )
    if [playbook.id for playbook in found if not playbook.products] != [found[-1].id]:
        raise SchemaError("playbooks.yaml: exactly one general playbook, the last")
    return tuple(found)


@lru_cache(maxsize=1)
def get_playbooks() -> tuple[Playbook, ...]:
    return load()


def for_finding(finding) -> Playbook | None:
    """The playbook of a gateway with a flaw of its own that attackers use, or None."""
    if finding.fingerprint_id not in GATEWAYS:
        return None
    if not any(cve.get("own") and cve.get("active") for cve in finding.cves or []):
        return None
    product = identify(finding.asset.vendor, finding.asset.product)
    playbooks = get_playbooks()
    return next((one for one in playbooks if product and product.id in one.products), playbooks[-1])
