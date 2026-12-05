"""Reading DMARC aggregate reports safely (ADR 0012).

A report arrives as XML, as gzip-compressed XML or inside a zip (RFC 9990; zip came from RFC
7489). Nothing here trusts the file:

* compressed data is decompressed in a stream that stops at ``DMARC_MAX_XML_BYTES``, so a small
  file cannot grow into gigabytes; a zip may hold at most ``DMARC_MAX_ZIP_MEMBERS`` files, never a
  nested archive or an encrypted member, and nothing is written to disk;
* XML is parsed with defusedxml, which refuses document type declarations, entity expansion and
  external references (RFC 9990 section 8.1);
* every value is validated and cut to the size of its column, a bad row is skipped and counted,
  and a report with more than ``DMARC_MAX_RECORDS`` rows is refused.

Both the RFC 9990 namespace and the older namespace-less documents of RFC 7489 are read.
"""

from __future__ import annotations

import io
import ipaddress
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from xml.etree.ElementTree import Element, ParseError

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as SafeElementTree
from django.conf import settings
from django.utils import timezone

POLICIES = ("none", "quarantine", "reject")
DISPOSITIONS = ("none", "pass", "quarantine", "reject")
ALIGNMENT = ("r", "s")
# Reasons a receiver gives for applying another policy than the published one (RFC 7489 and RFC
# 9990). The first three mean the mail was forwarded, which DMARC cannot repair at the sender.
FORWARDED_REASONS = frozenset({"forwarded", "mailing_list", "trusted_forwarder"})
REASONS = FORWARDED_REASONS | {"sampled_out", "local_policy", "policy_test_mode", "other"}
AUTH_RESULTS = frozenset(
    {"none", "pass", "fail", "softfail", "neutral", "policy", "temperror", "permerror"}
)
MAX_DKIM_RESULTS = 10
EARLIEST = datetime(2000, 1, 1, tzinfo=UTC)


class ReportError(Exception):
    """A file or document that is not a usable report. The message is safe to show."""


@dataclass
class Record:
    source_ip: str
    count: int
    disposition: str
    dkim_aligned: bool
    spf_aligned: bool
    reasons: list[dict]
    header_from: str
    envelope_from: str
    dkim: list[dict]
    spf_domain: str
    spf_result: str

    @property
    def passed(self) -> bool:
        return self.dkim_aligned or self.spf_aligned

    @property
    def forwarded(self) -> bool:
        return any(reason["type"] in FORWARDED_REASONS for reason in self.reasons)

    @property
    def signed_by(self) -> tuple[str, str]:
        """The domain and selector of the first DKIM signature that passed, or ("", "")."""
        for result in self.dkim:
            if result["result"] == "pass" and result["domain"]:
                return result["domain"], result["selector"]
        return "", ""


@dataclass
class Report:
    reporter: str
    reporter_email: str
    report_id: str
    begin: datetime
    end: datetime
    domain: str
    policy: dict
    records: list[Record] = field(default_factory=list)
    skipped_rows: int = 0

    @property
    def reporter_key(self) -> str:
        """Who sent it, for telling duplicates apart: report ids are unique per reporter."""
        return (self.reporter_email or self.reporter).lower()[:254]

    @property
    def messages(self) -> int:
        return sum(record.count for record in self.records)

    @property
    def passed(self) -> int:
        return sum(record.count for record in self.records if record.passed)


# --- Files to documents -----------------------------------------------------------------------


def _size(number: int) -> str:
    for unit, size in (("MB", 1 << 20), ("KB", 1 << 10)):
        if number >= size:
            return f"{number // size} {unit}"
    return f"{number} bytes"


def _limit_text() -> str:
    return _size(settings.DMARC_MAX_XML_BYTES)


def gunzip(data: bytes, limit: int | None = None) -> bytes:
    """The content of a gzip file, decompressed in steps that never pass ``limit`` bytes."""
    limit = settings.DMARC_MAX_XML_BYTES if limit is None else limit
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = bytearray()
    pending = data
    try:
        while pending and not decompressor.eof:
            out += decompressor.decompress(pending, limit + 1 - len(out))
            if len(out) > limit:
                raise ReportError(f"it is larger than {_limit_text()} once decompressed")
            pending = decompressor.unconsumed_tail
    except zlib.error:
        raise ReportError("it is not a valid gzip file") from None
    if not decompressor.eof:
        raise ReportError("the gzip file is cut short")
    return bytes(out)


def unzip(data: bytes, limit: int | None = None) -> list[tuple[str, bytes]]:
    """The XML files of a zip archive, each read in steps that never pass ``limit`` bytes."""
    limit = settings.DMARC_MAX_XML_BYTES if limit is None else limit
    documents = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = [info for info in archive.infolist() if not info.is_dir()]
            if len(members) > settings.DMARC_MAX_ZIP_MEMBERS:
                raise ReportError(
                    f"the zip holds {len(members)} files; at most "
                    f"{settings.DMARC_MAX_ZIP_MEMBERS} are read"
                )
            for info in members:
                name = info.filename.rsplit("/", 1)[-1][:200]
                lowered = name.lower()
                if info.flag_bits & 0x1:
                    raise ReportError(f"{name} is encrypted")
                if lowered.endswith((".gz", ".zip", ".tgz", ".7z", ".rar")):
                    raise ReportError(f"{name} is an archive inside the archive; it is not read")
                if not lowered.endswith(".xml"):
                    continue
                with archive.open(info) as stream:
                    content = stream.read(limit + 1)
                if len(content) > limit:
                    raise ReportError(f"{name} is larger than {_limit_text()} once decompressed")
                documents.append((name, content))
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, OSError):
        raise ReportError("it is not a zip file that can be read") from None
    except (EOFError, zlib.error):
        raise ReportError("the zip file is damaged") from None
    if not documents:
        raise ReportError("the zip holds no XML file")
    return documents


def documents(data: bytes, filename: str = "") -> list[tuple[str, bytes]]:
    """The XML documents in one file: itself, the content of a gzip file, or the XML files of a
    zip. The type is read from the first bytes, never from the name."""
    if len(data) > settings.DMARC_MAX_FILE_BYTES:
        raise ReportError(f"it is larger than {_size(settings.DMARC_MAX_FILE_BYTES)}")
    if data[:2] == b"\x1f\x8b":
        return [(filename, gunzip(data))]
    if data[:4] == b"PK\x03\x04":
        return unzip(data)
    if data.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] == b"<":
        if len(data) > settings.DMARC_MAX_XML_BYTES:
            raise ReportError(f"it is larger than {_limit_text()}")
        return [(filename, data)]
    raise ReportError("it is not XML, gzip or zip")


# --- Documents to reports ---------------------------------------------------------------------


def _strip_namespaces(root: Element) -> None:
    for element in root.iter():
        if isinstance(element.tag, str) and "}" in element.tag:
            element.tag = element.tag.split("}", 1)[1]


def _text(element: Element | None, path: str, limit: int) -> str:
    if element is None:
        return ""
    found = element.find(path)
    if found is None or found.text is None:
        return ""
    return " ".join(found.text.split())[:limit]


def _domain(value: str) -> str:
    """A domain name in its ASCII form, lower case, without the final dot; "" if invalid."""
    name = value.strip().rstrip(".").lower()
    if not name or len(name) > 253:
        return ""
    try:
        name = name.encode("idna").decode("ascii") if not name.isascii() else name
    except UnicodeError:
        return ""
    labels = name.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return ""
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789-_")
    if any(set(label) - allowed for label in labels):
        return ""
    return name


def _timestamp(text: str) -> datetime | None:
    try:
        value = int(text)
    except ValueError:
        return None
    try:
        moment = datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None
    latest = timezone.now() + timedelta(days=2)
    return moment if EARLIEST <= moment <= latest else None


def _choice(value: str, allowed) -> str:
    value = value.lower()
    return value if value in allowed else ""


def _policy(element: Element | None) -> dict:
    pct = _text(element, "pct", 3)
    policy = {
        "p": _choice(_text(element, "p", 12), POLICIES),
        "sp": _choice(_text(element, "sp", 12), POLICIES),
        "np": _choice(_text(element, "np", 12), POLICIES),
        "adkim": _choice(_text(element, "adkim", 1), ALIGNMENT),
        "aspf": _choice(_text(element, "aspf", 1), ALIGNMENT),
        "pct": int(pct) if pct.isdigit() and int(pct) <= 100 else None,
        "testing": _choice(_text(element, "testing", 1), ("y", "n")),
        "fo": _text(element, "fo", 20),
    }
    return {key: value for key, value in policy.items() if value not in ("", None)}


def _record(element: Element, domain: str) -> Record | None:
    row = element.find("row")
    try:
        address = str(ipaddress.ip_address(_text(row, "source_ip", 64)))
        count = int(_text(row, "count", 12))
    except ValueError:
        return None
    if not 0 < count <= 1_000_000_000:
        return None
    evaluated = row.find("policy_evaluated") if row is not None else None
    reasons = []
    for reason in (evaluated.findall("reason") if evaluated is not None else [])[:5]:
        kind = _text(reason, "type", 30).lower()
        reasons.append(
            {"type": kind if kind in REASONS else "other", "comment": _text(reason, "comment", 200)}
        )
    identifiers = element.find("identifiers")
    auth = element.find("auth_results")
    dkim = []
    for signature in (auth.findall("dkim") if auth is not None else [])[:MAX_DKIM_RESULTS]:
        dkim.append(
            {
                "domain": _domain(_text(signature, "domain", 253)),
                "selector": _text(signature, "selector", 100),
                "result": _choice(_text(signature, "result", 12), AUTH_RESULTS) or "other",
            }
        )
    spf = auth.find("spf") if auth is not None else None
    return Record(
        source_ip=address,
        count=count,
        disposition=_choice(_text(evaluated, "disposition", 12), DISPOSITIONS),
        dkim_aligned=_text(evaluated, "dkim", 12).lower() == "pass",
        spf_aligned=_text(evaluated, "spf", 12).lower() == "pass",
        reasons=reasons,
        header_from=_domain(_text(identifiers, "header_from", 253)) or domain,
        envelope_from=_domain(_text(identifiers, "envelope_from", 253)),
        dkim=dkim,
        spf_domain=_domain(_text(spf, "domain", 253)),
        spf_result=(_choice(_text(spf, "result", 12), AUTH_RESULTS) or "other")
        if spf is not None
        else "",
    )


def parse(xml: bytes) -> Report:
    """One aggregate report from its XML. Raises ``ReportError`` for anything unusable."""
    try:
        root = SafeElementTree.fromstring(
            xml, forbid_dtd=True, forbid_entities=True, forbid_external=True
        )
    except DefusedXmlException:
        raise ReportError("it declares a document type or entities, which are refused") from None
    except (ParseError, ValueError):
        raise ReportError("it is not well-formed XML") from None
    _strip_namespaces(root)
    if root.tag != "feedback":
        raise ReportError("it is not a DMARC aggregate report")
    metadata = root.find("report_metadata")
    published = root.find("policy_published")
    report_id = _text(metadata, "report_id", 200)
    reporter = _text(metadata, "org_name", 200)
    if not report_id or not reporter:
        raise ReportError("the report has no reporter or no report id")
    domain = _domain(_text(published, "domain", 253))
    if not domain:
        raise ReportError("the report names no valid domain")
    date_range = metadata.find("date_range")
    begin = _timestamp(_text(date_range, "begin", 20))
    end = _timestamp(_text(date_range, "end", 20))
    if begin is None or end is None or not begin <= end or end - begin > timedelta(days=366):
        raise ReportError("the report has no valid date range")
    elements = root.findall("record")
    if len(elements) > settings.DMARC_MAX_RECORDS:
        raise ReportError(
            f"the report has {len(elements)} rows; at most {settings.DMARC_MAX_RECORDS} are read"
        )
    email = _text(metadata, "email", 254)
    report = Report(
        reporter=reporter,
        reporter_email=email if "@" in email else "",
        report_id=report_id,
        begin=begin,
        end=end,
        domain=domain,
        policy=_policy(published),
    )
    for element in elements:
        record = _record(element, domain)
        if record is None:
            report.skipped_rows += 1
        else:
            report.records.append(record)
    return report


def read(data: bytes, filename: str = "") -> tuple[list[Report], list[str]]:
    """Every report in one file, and what could not be read, in words."""
    name = (filename or "the file").rsplit("/", 1)[-1][:200]
    try:
        found = documents(data, name)
    except ReportError as exc:
        return [], [f"{name}: {exc}"]
    reports, errors = [], []
    for document_name, xml in found:
        try:
            reports.append(parse(xml))
        except ReportError as exc:
            errors.append(f"{document_name or name}: {exc}")
    return reports, errors
