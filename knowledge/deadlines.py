"""The timelines of CISA's BOD 26-04 as data (``deadlines.yaml``), looked up by its four facts."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from itertools import product
from pathlib import Path

import yaml

from .schema import SchemaError

PATH = Path(__file__).resolve().parent / "deadlines.yaml"
FACTS = ("exposed", "kev", "automatable", "total_impact")


@dataclass(frozen=True)
class Row:
    row: int
    exposed: bool
    kev: bool
    automatable: bool
    total_impact: bool
    days: int | None
    triage: bool

    @property
    def label(self) -> str:
        if self.days is None:
            return "at the next upgrade"
        return f"{self.days} days" + (", and look for an intrusion" if self.triage else "")


@dataclass(frozen=True)
class Table:
    name: str
    source: str
    rows: dict[tuple[bool, ...], Row]

    def row(self, **facts: bool) -> Row:
        return self.rows[tuple(bool(facts[name]) for name in FACTS)]


def load(path: Path = PATH) -> Table:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"version", "name", "source", "rows"}:
        raise SchemaError("deadlines.yaml: version, name, source and rows, and nothing else")
    rows = {}
    for item in data["rows"]:
        try:
            row = Row(**item)
        except TypeError as exc:
            raise SchemaError(f"deadlines.yaml: {exc}") from None
        if not all(isinstance(getattr(row, name), bool) for name in (*FACTS, "triage")):
            raise SchemaError(f"deadlines.yaml: row {row.row}: yes or no")
        if row.days is not None and not (isinstance(row.days, int) and 0 < row.days <= 365):
            raise SchemaError(f"deadlines.yaml: row {row.row}: days")
        rows[tuple(getattr(row, name) for name in FACTS)] = row
    if set(rows) != set(product((True, False), repeat=4)) or len(data["rows"]) != 16:
        raise SchemaError("deadlines.yaml: one row for each combination of the four facts")
    return Table(str(data["name"]), str(data["source"]), rows)


@lru_cache(maxsize=1)
def get_table() -> Table:
    return load()
