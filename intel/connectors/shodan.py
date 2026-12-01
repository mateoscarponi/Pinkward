"""Shodan, the first search-engine connector (ADR 0009).

One request per address: ``GET /shodan/host/{ip}`` (research R3.7). No filtered search is ever
sent, so the platform cannot be used to look for other people's systems, and no query credit is
spent on searches. The key comes from the environment (``SHODAN_API_KEY``), is sent only to the
API, and is never stored or logged.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import requests
from django.conf import settings
from django.utils import timezone

from inventory.importers import CVE_ID, Row, clean_text

from .base import Connector, ConnectorError, Target

MAX_BYTES = 2 * 1024 * 1024
_MODULE_SUFFIX = re.compile(r"-(simple-new|simple|new)$")


def _get(path: str, *, key: str) -> dict | None:
    """One API call. ``None`` when the engine has nothing on that address (HTTP 404)."""
    try:
        response = requests.get(
            settings.SHODAN_API_URL.rstrip("/") + path,
            params={"key": key},
            headers={"User-Agent": settings.OUTBOUND_USER_AGENT, "Accept": "application/json"},
            timeout=(5, 20),
            stream=True,
        )
    except requests.RequestException as exc:
        # Exception texts can repeat the URL, and the URL carries the key: keep only the type.
        raise ConnectorError(f"Shodan could not be reached ({exc.__class__.__name__}).") from None
    try:
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise ConnectorError(f"Shodan answered HTTP {response.status_code}.")
        body = response.raw.read(MAX_BYTES + 1, decode_content=True)
    finally:
        response.close()
    if len(body) > MAX_BYTES:
        raise ConnectorError("Shodan's answer was too large.")
    try:
        data = json.loads(body)
    except ValueError:
        raise ConnectorError("Shodan's answer was not JSON.") from None
    return data if isinstance(data, dict) else None


def _when(value) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def normalize(
    host: dict | None,
    *,
    now: datetime,
    max_age_days: int,
    prefer: Callable[[str], bool] | None = None,
) -> list[Row]:
    """Shodan's host answer as import rows, one per service ("banner").

    Services last seen more than ``max_age_days`` ago are left out: old data would reopen
    exposures that are long gone. Banner text is cut to 256 printable characters, as for every
    import, and only well-formed CVE identifiers are kept.
    """
    if not host:
        return []
    rows = []
    oldest = now - timedelta(days=max_age_days)
    for banner in host.get("data") or []:
        if not isinstance(banner, dict):
            continue
        try:
            port = int(banner.get("port"))
        except (TypeError, ValueError):
            continue
        if not 0 < port < 65536:
            continue
        seen = _when(banner.get("timestamp")) or now
        if seen < oldest:
            continue
        transport = str(banner.get("transport") or "tcp").lower()
        module = str((banner.get("_shodan") or {}).get("module") or "").lower()
        names = [str(n).lower() for n in banner.get("hostnames") or host.get("hostnames") or []]
        chosen = next((n for n in names if prefer and prefer(n)), names[0] if names else "")
        vulns = banner.get("vulns") or {}
        rows.append(
            Row(
                ip=str(banner.get("ip_str") or host.get("ip_str") or ""),
                port=port,
                transport=transport if transport in ("tcp", "udp") else "tcp",
                protocol=clean_text(_MODULE_SUFFIX.sub("", module), 80),
                product=clean_text(banner.get("product"), 120),
                version=clean_text(banner.get("version"), 80),
                hostname=clean_text(chosen, 253),
                country=clean_text(host.get("country_code"), 2).upper(),
                observed_at=seen,
                banner=clean_text(banner.get("data"), 256),
                cves=tuple(sorted(cve.upper() for cve in vulns if CVE_ID.match(str(cve).upper()))),
            )
        )
    return rows


class ShodanConnector(Connector):
    name = "shodan"
    label = "Shodan"
    off_message = (
        "The Shodan connector is off: no API key is set. Add SHODAN_API_KEY to the environment "
        "(or to .env in development) and restart."
    )

    def __init__(self, api_key: str | None = None, *, fetch: Callable | None = None):
        self.api_key = settings.SHODAN_API_KEY if api_key is None else api_key
        self._fetch = fetch or _get

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def lookup(self, target: Target, *, prefer=None) -> list[Row]:
        if not self.enabled:
            raise ConnectorError(self.off_message)
        host = self._fetch(f"/shodan/host/{target.ip}", key=self.api_key)
        return normalize(
            host,
            now=timezone.now(),
            max_age_days=settings.SEARCH_ENGINE_MAX_AGE_DAYS,
            prefer=prefer,
        )


class RecordedShodan(ShodanConnector):
    """Training organizations: Shodan's answers come from recordings, with no key and no
    request (``intel/recordings/shodan``)."""

    off_message = ""

    def __init__(self, scenario: str = "logistics"):
        from intel import recordings

        super().__init__(
            api_key="recorded", fetch=lambda path, key: recordings.shodan(path, scenario)
        )
