"""Which product is this? One catalogue for every name a product goes by (``products.yaml``).

Sources never agree on names. CISA's catalogue of exploited flaws writes Cisco's firewall in more
than seven ways, an imported file may say "cisco asa", and a CVE record "Cisco Secure Firewall
Adaptive Security Appliance (ASA) Software". :func:`identify` answers for one text and
:func:`named_in` for a text that may name several. Versions are compared in ``knowledge.versions``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from .schema import FINGERPRINT_ID, SchemaError

PRODUCTS_FILE = Path(__file__).resolve().parent / "products.yaml"
# The kinds of way in, for the views that group by them.
DOORS = {
    "vpn": "VPN and remote access gateways",
    "firewall": "Firewall and network management",
    "file-transfer": "File transfer servers",
    "remote-support": "Remote support tools",
    "management": "Servers that manage other systems",
    "mail": "Mail servers",
    "collaboration": "Business applications",
    "build": "Code and build servers",
    "ai": "AI services",
    "web-site": "Web site software",
}
_KEYS = {"id", "maker", "name", "door", "names", "maker_only", "kev", "eol", "fingerprints"}
_REQUIRED = _KEYS - {"maker_only", "kev", "eol"}


def plain(text: str) -> str:
    """Lower case, underscores as spaces, single spaces."""
    return " ".join(str(text or "").replace("_", " ").lower().split())


@dataclass(frozen=True)
class Product:
    id: str
    maker: str
    name: str
    door: str
    names: tuple[str, ...]
    fingerprints: tuple[str, ...]
    maker_only: tuple[str, ...] = ()
    kev: tuple[str, ...] = ()
    eol: str = ""

    @property
    def label(self) -> str:
        return (
            self.name
            if self.name.lower().startswith(self.maker.lower())
            else (f"{self.maker} {self.name}")
        )

    @property
    def door_name(self) -> str:
        return DOORS[self.door]


class Catalogue:
    def __init__(self, products: list[Product]):
        self._by_id = {product.id: product for product in products}
        if len(self._by_id) != len(products):
            raise SchemaError("products.yaml: duplicate ids")
        owners: dict[str, Product] = {}
        for product in products:
            for name in product.names:
                if owners.setdefault(name, product) is not product:
                    raise SchemaError(f"products.yaml: two products are called {name!r}")
        # Longest first, so the most specific name wins.
        ordered = sorted(owners, key=len, reverse=True)
        self._owners = owners
        self._pattern = re.compile(
            r"(?<![a-z0-9])(?:" + "|".join(re.escape(name) for name in ordered) + r")(?![a-z0-9])"
        )
        self._makers = {name: p for p in products for name in p.maker_only}
        self._kev = {plain(line): p for p in products for line in p.kev}

    def __len__(self) -> int:
        return len(self._by_id)

    def all(self) -> list[Product]:
        return list(self._by_id.values())

    def get(self, product_id: str) -> Product | None:
        return self._by_id.get(product_id)

    def named_in(self, text: str) -> list[Product]:
        """Every product the text names, the most specific name first."""
        found = {match.group() for match in self._pattern.finditer(plain(text))}
        products = [self._owners[name] for name in sorted(found, key=lambda n: (-len(n), n))]
        return list(dict.fromkeys(products))

    def identify(self, vendor: str, product: str = "") -> Product | None:
        """The product an inventory entry is about, or None when its name is not one we know."""
        found = self.named_in(f"{vendor} {product}") or self.named_in(product)
        if found:
            return found[0]
        # Only the maker is known. With an unknown product next to it, guessing would be wrong.
        if not plain(product) or plain(product) == plain(vendor):
            return self._makers.get(plain(vendor))
        return None

    def for_kev(self, vendor: str, product: str) -> list[Product]:
        """The products an entry of CISA's catalogue is about."""
        found = self.named_in(f"{vendor} {product}")
        extra = self._kev.get(plain(f"{vendor} | {product}"))
        return list(dict.fromkeys([*found, *([extra] if extra else [])]))


def _texts(entry: dict, key: str, *, lower: bool) -> tuple[str, ...]:
    values = entry.get(key, [])
    if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
        raise SchemaError(f"{entry.get('id')}: {key} must be a list of texts")
    if lower and any(value != plain(value) for value in values):
        raise SchemaError(f"{entry['id']}: {key} must be plain lower case")
    return tuple(values)


def parse(data) -> Catalogue:
    from .registry import get_knowledge_base

    entries = data.get("products") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise SchemaError("products.yaml: a list of products is required")
    known = {fp.id for fp in get_knowledge_base().all()}
    products = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) - _KEYS or _REQUIRED - set(entry):
            raise SchemaError(f"products.yaml: wrong keys in {entry!r}")
        if not FINGERPRINT_ID.match(str(entry["id"])):
            raise SchemaError(f"products.yaml: {entry['id']!r} is not kebab-case")
        if entry["door"] not in DOORS:
            raise SchemaError(f"{entry['id']}: unknown door {entry['door']!r}")
        fingerprints = _texts(entry, "fingerprints", lower=True)
        if not fingerprints or set(fingerprints) - known:
            raise SchemaError(f"{entry['id']}: unknown fingerprints {fingerprints}")
        names = _texts(entry, "names", lower=True)
        if not names:
            raise SchemaError(f"{entry['id']}: names are required")
        products.append(
            Product(
                id=entry["id"],
                maker=entry["maker"],
                name=entry["name"],
                door=entry["door"],
                names=names,
                fingerprints=fingerprints,
                maker_only=_texts(entry, "maker_only", lower=True),
                kev=_texts(entry, "kev", lower=False),
                eol=str(entry.get("eol", "")),
            )
        )
    return Catalogue(products)


@lru_cache(maxsize=1)
def get_products() -> Catalogue:
    with PRODUCTS_FILE.open(encoding="utf-8") as handle:
        return parse(yaml.safe_load(handle))


def identify(vendor: str, product: str = "") -> Product | None:
    return get_products().identify(vendor, product)


def named_in(text: str) -> list[Product]:
    return get_products().named_in(text)
