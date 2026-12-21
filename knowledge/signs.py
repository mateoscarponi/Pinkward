"""Recognise a product from what it says about itself (``signs.yaml``).

Pure functions over answers already received: this module never opens a connection. The requests
are made by ``validation.probes``, one GET each, through the egress guard.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from .products import Product, get_products
from .schema import SchemaError

SIGNS_FILE = Path(__file__).resolve().parent / "signs.yaml"
_PATH = re.compile(r"^/[A-Za-z0-9/._\-]*$")
MAX_ASK = 3


@dataclass(frozen=True)
class Home:
    where: str  # "body", "title" or a header's name
    text: str
    version: re.Pattern | None


@dataclass(frozen=True)
class Ask:
    path: str
    says: str
    version: re.Pattern | None
    open: str


@dataclass(frozen=True)
class Sign:
    product: Product
    problem: str
    home: Home | None
    ask: tuple[Ask, ...]
    ports: tuple[int, ...]


def _find(pattern: re.Pattern | None, text: str) -> str:
    match = pattern.search(text) if pattern else None
    return match.group(1)[:40] if match else ""


def recognise(headers: dict[str, str], title: str, body: str) -> tuple[Sign, str] | None:
    """The product that answered a plain request, and its version when it says it."""
    low_body, low_title = body.lower(), title.lower()
    for sign in get_signs():
        home = sign.home
        if home is None:
            continue
        if home.where in ("body", "title"):
            text, low = (body, low_body) if home.where == "body" else (title, low_title)
            if home.text in low:
                return sign, _find(home.version, body if home.where == "body" else text)
        elif home.where in headers and home.text in headers[home.where].lower():
            return sign, _find(home.version, headers[home.where])
    return None


def answer(ask: Ask, status: int, body: str) -> tuple[bool, str]:
    """Whether the answer to one further request confirms the product, and the version in it."""
    if status != 200 or (ask.says != "." and ask.says not in body.lower()):
        return False, ""
    return True, _find(ask.version, body)


def for_product(product_id: str) -> Sign | None:
    return next((sign for sign in get_signs() if sign.product.id == product_id), None)


def on_port(port: int) -> list[Sign]:
    """The products that say nothing on their home page and usually listen on this port."""
    return [sign for sign in get_signs() if sign.home is None and port in sign.ports]


def _pattern(entry: dict, name: str) -> re.Pattern | None:
    if "version" not in entry:
        return None
    pattern = re.compile(entry["version"], re.I)
    if pattern.groups != 1:
        raise SchemaError(f"{name}: a version pattern needs exactly one group")
    return pattern


def _home(entry: dict | None, name: str) -> Home | None:
    if entry is None:
        return None
    where = set(entry) & {"body", "title", "header"}
    if len(where) != 1 or set(entry) - {"body", "title", "header", "says", "version"}:
        raise SchemaError(f"{name}: home needs one of body, title or header")
    kind = where.pop()
    if kind == "header":
        header, text = entry["header"], entry.get("says", "")
    else:
        header, text = kind, entry[kind]
        if len(text) < 4:
            raise SchemaError(f"{name}: a text this short would match anything")
    if header != header.lower() or text != text.lower():
        raise SchemaError(f"{name}: signs are lower case")
    return Home(header, text, _pattern(entry, name))


def _ask(entry: dict, name: str) -> Ask:
    if not {"path", "says"} <= set(entry) <= {"path", "says", "version", "open"}:
        raise SchemaError(f"{name}: wrong keys in ask")
    if not _PATH.match(entry["path"]) or entry["says"] != entry["says"].lower():
        raise SchemaError(f"{name}: a plain path and a lower-case text are required")
    return Ask(entry["path"], entry["says"], _pattern(entry, name), entry.get("open", ""))


def parse(data) -> tuple[Sign, ...]:
    from .registry import get_knowledge_base

    problems = {tag for fp in get_knowledge_base().all() for tag in fp.protocols}
    signs = []
    for entry in data["signs"]:
        name = str(entry.get("product"))
        if set(entry) - {"product", "problem", "home", "ask", "ports"}:
            raise SchemaError(f"signs.yaml: {name}: unknown keys")
        product = get_products().get(name)
        if product is None:
            raise SchemaError(f"signs.yaml: {name} is not in products.yaml")
        problem = entry.get("problem")
        if problem not in problems:
            raise SchemaError(f"signs.yaml: {name}: unknown problem {problem!r}")
        asks = tuple(_ask(ask, name) for ask in entry.get("ask", []))
        home, ports = _home(entry.get("home"), name), tuple(entry.get("ports", ()))
        if len(asks) > MAX_ASK or (home is None and not (asks and ports)):
            raise SchemaError(f"signs.yaml: {name}: needs a home, or ports and up to {MAX_ASK} ask")
        signs.append(Sign(product, problem, home, asks, ports))
    return tuple(signs)


@lru_cache(maxsize=1)
def get_signs() -> tuple[Sign, ...]:
    with SIGNS_FILE.open(encoding="utf-8") as handle:
        return parse(yaml.safe_load(handle))
