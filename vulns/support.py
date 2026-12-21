"""Until when the maker of a product publishes security fixes for a version (R25.1, R25.2).

Three places say it, in this order: the date the owner wrote for one device, the dates read by
hand from the makers' own pages (``knowledge/support_dates.yaml``), and endoflife.date, a free
public catalogue. The platform ships a compact copy of the last one (``data/lifecycle.json``) and
asks once a day whether it changed. **The whole catalogue is asked for**, never the products an
organization runs (D25.1).

The answer is *supported*, *ends within a year*, *ended* or *not known*, and not known is said:
it is never taken for supported.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from functools import lru_cache
from pathlib import Path

import requests
from django.conf import settings
from django.utils import timezone

from knowledge import versions
from knowledge.products import get_products, plain
from knowledge.support_dates import get_dates

from .models import Lifecycle, SyncRun
from .sync import MAX_DOWNLOAD_BYTES, SyncError

SNAPSHOT = Path(__file__).resolve().parent / "data" / "lifecycle.json"
SITE = "https://endoflife.date"
SOON = timedelta(days=365)
SUPPORTED, ENDS_SOON, ENDED, UNKNOWN = "supported", "soon", "ended", "unknown"


@dataclass(frozen=True)
class Support:
    state: str
    product: str = ""
    line: str = ""  # the release line or the model, as its maker writes it
    ends: date | None = None
    source: str = ""
    url: str = ""
    extended: date | None = None  # support some customers pay for
    latest: str = ""  # the newest release of the line, when the catalogue has it
    latest_on: date | None = None
    behind: bool = False  # an older release than that one
    current: tuple[str, ...] = ()  # lines of the product that still get fixes
    why: str = ""  # why it is not known

    @property
    def label(self) -> str:
        return {
            SUPPORTED: "Supported",
            ENDS_SOON: "Support ends within a year",
            ENDED: "Support ended",
            UNKNOWN: "Not known",
        }[self.state]

    @property
    def tone(self) -> str:
        return {SUPPORTED: "ok", ENDS_SOON: "warn", ENDED: "fail"}.get(self.state, "neutral")


def extract(data: dict) -> dict[str, dict]:
    """The dates of the catalogue's products: {product id: {"name", "lines"}}."""
    listed = {item["name"]: item for item in data["result"] if isinstance(item, dict)}
    found = {}
    for product in get_products().all():
        item = listed.get(product.eol)
        if item is None:
            continue
        lines = []
        for release in item.get("releases") or []:
            if versions.parse(str(release.get("name"))) is None:
                continue
            line = {"line": str(release["name"])[:40], "ended": bool(release.get("isEol"))}
            for key, name in (("ends", "eolFrom"), ("extended", "eoesFrom")):
                if release.get(name):
                    line[key] = date.fromisoformat(str(release[name])[:10]).isoformat()
            newest = release.get("latest") or {}
            if versions.parse(str(newest.get("name"))) and newest.get("date"):
                line["latest"] = str(newest["name"])[:40]
                line["latest_on"] = date.fromisoformat(str(newest["date"])[:10]).isoformat()
            lines.append(line)
        # "2" next to "2.580" would swallow every old 2.x release.
        parsed = {line["line"]: versions.parse(line["line"]) for line in lines}
        lines = [
            line
            for line in lines
            if not any(
                len(other) > len(parsed[line["line"]])
                and other[: len(parsed[line["line"]])] == parsed[line["line"]]
                for other in parsed.values()
            )
        ]
        if lines:
            found[product.id] = {"name": product.eol, "lines": lines}
    return found


def _fetch(url: str, etag: str) -> tuple[dict | None, str]:
    """The catalogue and its version mark; None when it did not change."""
    headers = {"User-Agent": settings.OUTBOUND_USER_AGENT}
    if etag:
        headers["If-None-Match"] = etag
    response = requests.get(url, headers=headers, timeout=(10, 60))
    if response.status_code == 304:
        return None, etag
    response.raise_for_status()
    if len(response.content) > MAX_DOWNLOAD_BYTES:
        raise SyncError("the catalogue is unexpectedly large")
    return response.json(), response.headers.get("ETag", "")[:128]


def sync(fetch: Callable[[str, str], tuple[dict | None, str]] = _fetch) -> SyncRun:
    run = SyncRun(source=SyncRun.Source.LIFECYCLE)
    last = SyncRun.objects.filter(source=run.source, ok=True).first()
    held = Lifecycle.objects.count()
    try:
        data, run.etag = fetch(settings.SUPPORT_DATES_URL, last.etag if last and held else "")
        if data is not None:
            found = extract(data)
            if not found or len(found) < held / 2:
                raise SyncError(f"the catalogue shrank from {held} to {len(found)} products")
            now = timezone.now()
            for product_id, item in found.items():
                Lifecycle.objects.update_or_create(
                    product_id=product_id, defaults={**item, "fetched_at": now}
                )
        run.ok, run.records = True, Lifecycle.objects.count()
    except (requests.RequestException, ValueError, KeyError, TypeError, SyncError) as exc:
        run.detail = f"{exc.__class__.__name__}: {exc}"[:255]
    run.save()
    return run


@lru_cache(maxsize=1)
def _snapshot() -> dict:
    return json.loads(SNAPSHOT.read_text(encoding="utf-8"))


def _catalogue(product_id: str) -> dict | None:
    """The newest dates we hold: the last sync, or the copy shipped with the platform."""
    shipped = _snapshot()
    held = Lifecycle.objects.filter(product_id=product_id).first()
    if held and held.fetched_at.date().isoformat() >= shipped["taken_on"]:
        return {"name": held.name, "lines": held.lines}
    return shipped["products"].get(product_id)


def _state(ends: date | None, ended: bool, today: date) -> str:
    if ends is None:
        return ENDED if ended else SUPPORTED
    if ends <= today:
        return ENDED
    return ENDS_SOON if ends <= today + SOON else SUPPORTED


def _line_of(version: str, lines: list[str]) -> str:
    """The longest line that the version belongs to: "7.2.5" is of "7.2", "7.20.1" is not."""
    own = versions.parse(version)
    best = ""
    for line in lines:
        parts = versions.parse(line)
        if own and parts and own[: len(parts)] == parts:
            best = max(best, line, key=lambda text: len(versions.parse(text) or ()))
    return best


def status(asset, today: date | None = None) -> Support:
    today = today or datetime.now(tz=timezone.get_current_timezone()).date()
    product = get_products().identify(asset.vendor, asset.product)
    name = product.label if product else " ".join(filter(None, (asset.vendor, asset.product)))
    if asset.support_ends:
        return Support(
            _state(asset.support_ends, False, today),
            product=name,
            line=asset.version,
            ends=asset.support_ends,
            source="the date someone here wrote for this device",
        )
    if product is None:
        why = "This product is not in our catalogue." if name else "Nobody wrote what it is."
        return Support(UNKNOWN, product=name, why=why)
    text = f" {plain(f'{asset.product} {asset.version}')} "
    for row in get_dates().get(product.id, ()):
        if any(f" {model} " in text for model in row.models) or (
            row.line and _line_of(asset.version, [row.line])
        ):
            return Support(
                _state(row.ends, False, today),
                product=name,
                line=row.name,
                ends=row.ends,
                source=f"{product.maker}'s own page, read on {row.checked}",
                url=row.source,
            )
    known = _catalogue(product.id)
    if known is None:
        return Support(UNKNOWN, product=name, why="We have no support dates for this product.")
    if not asset.version:
        return Support(UNKNOWN, product=name, why="We do not know its version.")
    match = _line_of(asset.version, [line["line"] for line in known["lines"]])
    if not match:
        return Support(UNKNOWN, product=name, why="We have no support dates for this version.")
    states = {
        line["line"]: _state(
            date.fromisoformat(line["ends"]) if line.get("ends") else None, line["ended"], today
        )
        for line in known["lines"]
    }
    line = next(line for line in known["lines"] if line["line"] == match)
    newest = line.get("latest", "")
    own, last = versions.parse(asset.version) or (), versions.parse(newest) or ()
    return Support(
        states[match],
        product=name,
        line=match,
        ends=date.fromisoformat(line["ends"]) if line.get("ends") else None,
        source="endoflife.date",
        url=f"{SITE}/{known['name']}",
        extended=date.fromisoformat(line["extended"]) if line.get("extended") else None,
        latest=newest,
        latest_on=date.fromisoformat(line["latest_on"]) if newest else None,
        # "7.2" is the first release of its line: the makers leave the zero out.
        behind=bool(newest) and own + (0,) * (8 - len(own)) < last + (0,) * (8 - len(last)),
        current=tuple(name for name, state in states.items() if state != ENDED)[:4],
    )
