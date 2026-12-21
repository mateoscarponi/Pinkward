"""Reads the files of scanners the owner ran (ADR 0026, research R41): nuclei, nmap, Prowler and
CISA's ScubaGear and ScubaGoggles.

Everything in them is untrusted and much of it is dangerous to keep: requests, answers, commands
and the settings of a cloud account may hold passwords. So nothing is copied by default; each
reader takes the few fields named here, and the rest is dropped before anything is stored.
"""

from __future__ import annotations

import io
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from html import unescape
from urllib.parse import urlsplit
from xml.etree.ElementTree import Element, ParseError

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeElementTree

from .importers import (
    CVE_ID,
    TRANSPORTS,
    ImportFormatError,
    Row,
    RowError,
    clean_text,
    parse_ip,
    parse_port,
    parse_time,
)

SEVERITIES = ("critical", "high", "medium", "low")
NOT_PROBLEMS = frozenset({"info", "informational"})
WEB_PORTS = {"http": 80, "https": 443}
CHECK_ID = re.compile(r"[\w.:/-]{1,200}", re.ASCII)
MAX_CVES = 20


@dataclass(frozen=True)
class ToolRow:
    """One thing a tool says about something of yours. Nobody here has checked it."""

    key: str  # what the tool looked for: its own id
    title: str = ""
    severity: str = ""
    # Where it is: a service, a cloud account ("aws:123456789012"), or names of yours.
    ip: str = ""
    port: int | None = None
    transport: str = "tcp"
    account: str = ""
    names: tuple[str, ...] = ()
    where: str = ""
    cves: tuple[str, ...] = ()
    advice: str = ""
    observed_at: datetime | None = None
    present: bool = True  # False: the tool looked again and it is fine now


@dataclass(frozen=True)
class Information:
    """A line about something that is not a problem. It is counted, and not kept."""


def read_json(text: str):
    """The JSON in ``text``, or a plain message: too deep and too long numbers included."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise ImportFormatError("The file is not complete JSON. Export it again.") from None


def record_of(value) -> dict:
    """``value`` if it is a JSON object, so that a field of another type never breaks a reader."""
    return value if isinstance(value, dict) else {}


def listed(value) -> list:
    if isinstance(value, list):
        return value
    return [] if value is None else [value]


def _severity(value) -> str:
    text = clean_text(value, 20).lower()
    return text if text in SEVERITIES or text in NOT_PROBLEMS else "unknown"


def _check_id(value) -> str:
    text = str(value or "")
    if not CHECK_ID.fullmatch(text):
        raise ValueError("the result does not say which check it is")
    return text


# --- nuclei -----------------------------------------------------------------------------------


def _address(url: str):
    """The parts of an address, without a user, a password or what follows the question mark."""
    try:
        parts = urlsplit(url if "://" in url else f"//{url}")
        return parts.scheme.lower(), (parts.hostname or "").lower(), parts.port, parts.path
    except ValueError:
        return "", "", None, ""


def _nuclei_row(item: dict) -> ToolRow | Information:
    info = record_of(item.get("info"))
    severity = _severity(info.get("severity"))
    if severity in NOT_PROBLEMS or item.get("matcher-status") is False:
        return Information()
    matcher = clean_text(item.get("matcher-name"), 80)
    template = _check_id(item.get("template-id"))
    scheme, host, port, path = _address(str(item.get("matched-at") or item.get("host") or ""))
    host = host or _address(str(item.get("host") or ""))[1]
    port = parse_port(item["port"]) if item.get("port") else port or WEB_PORTS.get(scheme)
    if not host and not item.get("ip"):
        raise ValueError("the result does not say where it is")
    try:
        ip = parse_ip(str(item.get("ip") or host))
    except ValueError:
        ip = ""  # a result about a name alone, such as a DNS record
    cves = [str(c).upper() for c in listed(record_of(info.get("classification")).get("cve-id"))]
    return ToolRow(
        key=f"{template}:{matcher}" if matcher else template,
        title=clean_text(info.get("name"), 160) or template,
        severity=severity,
        ip=ip if port else "",
        port=port if ip else None,
        transport="udp" if scheme == "udp" else "tcp",
        names=(clean_text(host, 253),) if host and host != ip else (),
        where=clean_text(path, 160) if path not in ("", "/") else "",
        cves=tuple(c for c in cves if CVE_ID.match(c))[:MAX_CVES],
        advice=clean_text(info.get("remediation"), 300),
        observed_at=parse_time(item.get("timestamp")),
    )


def parse_nuclei(stream: io.TextIOBase) -> Iterator[ToolRow | Information | RowError]:
    """nuclei's JSON Lines: one result per line (R41.1)."""
    first = True
    for number, line in enumerate(stream, start=1):
        if not line.strip():
            continue
        try:
            item = read_json(line)
        except ImportFormatError:
            item = None
        recognised = isinstance(item, dict) and "template-id" in item
        if first and not recognised:
            raise ImportFormatError(
                "This is not a nuclei result in JSON Lines. Run nuclei with -jsonl and upload "
                "the file it writes."
            )
        first = False
        if not recognised:
            yield RowError(number, "not a nuclei result")
            continue
        try:
            yield _nuclei_row(item)
        except ValueError as exc:
            yield RowError(number, str(exc))


# --- nmap -------------------------------------------------------------------------------------


def _epoch(value: str | None) -> datetime | None:
    try:
        return datetime.fromtimestamp(int(value or ""), tz=UTC)
    except (ValueError, OverflowError, OSError):
        return None


def _nmap_host(host: Element, when: datetime | None) -> Iterator[Row | RowError]:
    addresses = [a.get("addr", "") for a in host.findall("address") if a.get("addrtype") != "mac"]
    # Only the name somebody asked nmap for: a reverse name is chosen by whoever holds the address.
    asked = [h.get("name", "") for h in host.findall("hostnames/hostname[@type='user']")]
    for number, port in enumerate(host.findall("ports/port"), start=1):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        seen = service.attrib if service is not None else {}
        try:
            transport = port.get("protocol", "")
            if transport not in TRANSPORTS:
                raise ValueError("only TCP and UDP ports are read")
            yield Row(
                ip=parse_ip(addresses[0] if addresses else ""),
                port=parse_port(port.get("portid", "")),
                transport=transport,
                # Without -sV the name is only what usually runs on that port number.
                protocol=clean_text(seen.get("name"), 80).lower()
                if seen.get("method") == "probed"
                else "",
                product=clean_text(seen.get("product"), 120),
                version=clean_text(seen.get("version"), 80),
                hostname=clean_text(asked[0], 253).lower() if asked else "",
                observed_at=_epoch(host.get("endtime")) or when,
            )
        except ValueError as exc:
            yield RowError(number, str(exc))


def parse_nmap(stream: io.TextIOBase) -> Iterator[Row | RowError]:
    """nmap's XML output: the open ports, and nothing its scripts said (R41.2)."""
    try:
        root = SafeElementTree.fromstring(stream.read())
    except (ParseError, DefusedXmlException, ValueError):
        raise ImportFormatError(
            "The file is not complete XML. Run nmap with -oX and let it finish."
        ) from None
    if root.tag != "nmaprun":
        raise ImportFormatError("This XML was not written by nmap. Run nmap with -oX.")
    when = _epoch(root.get("start"))
    for host in root.iter("host"):
        yield from _nmap_host(host, when)


# --- Prowler ----------------------------------------------------------------------------------


@dataclass
class _Check:
    """What Prowler says of one check in one account: how many resources fail, and where."""

    title: str
    severity: str
    advice: str
    observed_at: datetime | None
    failing: int = 0
    regions: set[str] = field(default_factory=set)

    def row(self, account: str, check: str) -> ToolRow | Information:
        if self.severity in NOT_PROBLEMS:
            return Information()
        places = sorted(self.regions)[:5]
        where = f"{self.failing} resource{'s' if self.failing != 1 else ''}"
        return ToolRow(
            key=check,
            title=self.title,
            severity=self.severity,
            account=account,
            where=where + (f" in {', '.join(places)}" if places else ""),
            advice=self.advice,
            observed_at=self.observed_at,
            present=self.failing > 0,
        )


def parse_prowler(stream: io.TextIOBase) -> Iterator[ToolRow | Information | RowError]:
    """Prowler's JSON-OCSF, one row per check and account (R41.3). The names of the resources
    stay in Prowler's own report: a user's name may be a person's address."""
    data = read_json(stream.read())
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise ImportFormatError("This is not a Prowler report. Upload the .ocsf.json file.")
    if data and record_of(record_of(data[0].get("metadata")).get("product")).get("name") != (
        "Prowler"
    ):
        raise ImportFormatError("This is not a Prowler report. Upload the .ocsf.json file.")
    checks: dict[tuple[str, str], _Check] = {}
    for number, item in enumerate(data, start=1):
        cloud = record_of(item.get("cloud"))
        account = clean_text(record_of(cloud.get("account")).get("uid"), 64).lower()
        result = item.get("status_code")
        if result not in ("PASS", "FAIL") or item.get("status") == "Suppressed":
            yield Information()  # muted by its owner, or left for a person to look at
            continue
        try:
            check = _check_id(record_of(item.get("metadata")).get("event_code"))
            if not account:
                raise ValueError("the result does not say which cloud account it is about")
            found = record_of(item.get("finding_info"))
            seen = parse_time(found.get("created_time_dt"))
        except ValueError as exc:
            yield RowError(number, str(exc))
            continue
        key = (f"{clean_text(cloud.get('provider'), 20).lower()}:{account}", check)
        entry = checks.setdefault(
            key,
            _Check(
                title=clean_text(found.get("title"), 160) or check,
                severity=_severity(item.get("severity")),
                advice=clean_text(record_of(item.get("remediation")).get("desc"), 300),
                observed_at=seen,
            ),
        )
        if result == "FAIL":
            entry.failing += 1
            if region := clean_text(cloud.get("region"), 40):
                entry.regions.add(region)
    for (account, check), entry in checks.items():
        yield entry.row(account, check)


# --- ScubaGear and ScubaGoggles ---------------------------------------------------------------


def _tenant_domains(data: dict) -> list[str]:
    """The mail domains of the tenant, to find the one that is verified here."""
    raw = record_of(data.get("Raw"))
    names = [record_of(data["MetaData"]).get("DomainName")]
    names += [record_of(item).get("domain") for item in listed(raw.get("spf_records"))]
    names += [name for name in listed(raw.get("domains")) if isinstance(name, str)]
    return sorted({clean_text(name, 253).lower() for name in names if name})


def _scuba(stream: io.TextIOBase, tool: str, suite: str) -> Iterator[ToolRow | Information]:
    """The settings of a tenant against CISA's baselines, one row per rule (R43.8). What the
    settings are (``Raw``) holds people's names and addresses, so only the domains are read."""
    data = record_of(read_json(stream.read()))
    meta = record_of(data.get("MetaData"))
    if meta.get("Tool") != tool or not isinstance(data.get("Results"), dict):
        raise ImportFormatError(f"This is not a {tool} report. Upload its ScubaResults JSON file.")
    names = tuple(_tenant_domains(data))
    try:
        when = parse_time(meta.get("TimestampZulu"))
    except ValueError:
        raise ImportFormatError("The report does not say when it was made.") from None
    groups = [record_of(group) for product in data["Results"].values() for group in listed(product)]
    controls = [record_of(item) for group in groups for item in listed(group.get("Controls"))]
    for number, control in enumerate(controls, start=1):
        if control.get("Result") not in ("Pass", "Fail", "Warning"):
            yield Information()  # not checked, left out by its owner, or for a person to look at
            continue
        try:
            check = _check_id(control.get("Control ID"))
        except ValueError as exc:
            yield RowError(number, str(exc))
            continue
        # The text of the rule comes with the marks of a web page behind it.
        rule = clean_text(unescape(str(control.get("Requirement") or "").partition("<")[0]), 180)
        yield ToolRow(
            key=check,
            title=f"Not met: {rule or check}",
            names=names,
            where=suite,
            observed_at=when,
            present=control["Result"] != "Pass",
        )


PARSERS = {
    "nuclei": parse_nuclei,
    "nmap": parse_nmap,
    "prowler": parse_prowler,
    "scubagear": partial(_scuba, tool="ScubaGear", suite="Microsoft 365"),
    "scubagoggles": partial(_scuba, tool="ScubaGoggles", suite="Google Workspace"),
}
