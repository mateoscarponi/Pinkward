"""End-of-support dates read by hand from the makers' own pages (``support_dates.yaml``)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from functools import lru_cache
from pathlib import Path

import yaml

from .products import get_products, plain
from .schema import SchemaError
from .versions import parse

PATH = Path(__file__).resolve().parent / "support_dates.yaml"
_KEYS = {"product", "line", "models", "ends", "source", "checked"}


@dataclass(frozen=True)
class Row:
    product: str
    ends: date
    source: str
    checked: date
    line: str = ""  # a release line, as "9.1"
    models: tuple[str, ...] = ()  # or the models that ended, in plain lower case

    @property
    def name(self) -> str:
        return self.line or self.models[0].upper()


def load(path: Path = PATH) -> dict[str, tuple[Row, ...]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    rows: dict[str, list[Row]] = {}
    for item in data["dates"]:
        where = f"support_dates.yaml: {item.get('product')} {item.get('line') or ''}"
        if set(item) - _KEYS or not {"product", "ends", "source", "checked"} <= set(item):
            raise SchemaError(f"{where}: unknown or missing keys")
        if get_products().get(item["product"]) is None:
            raise SchemaError(f"{where}: not a product of products.yaml")
        if not (isinstance(item["ends"], date) and isinstance(item["checked"], date)):
            raise SchemaError(f"{where}: ends and checked are dates")
        if not str(item["source"]).startswith("https://"):
            raise SchemaError(f"{where}: source is the maker's page")
        models = tuple(item.get("models") or ())
        if bool(models) == bool(item.get("line")):
            raise SchemaError(f"{where}: either a line or models")
        if any(model != plain(model) for model in models) or (
            item.get("line") and not (isinstance(item["line"], str) and parse(item["line"]))
        ):
            raise SchemaError(f"{where}: write lines as text, and models in plain lower case")
        rows.setdefault(item["product"], []).append(Row(**{**item, "models": models}))
    return {
        product: tuple(sorted(found, key=lambda r: -len(parse(r.line) or ())))
        for product, found in rows.items()
    }


@lru_cache(maxsize=1)
def get_dates() -> dict[str, tuple[Row, ...]]:
    return load()
