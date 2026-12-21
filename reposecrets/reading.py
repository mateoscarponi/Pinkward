"""Reads a gitleaks report, JSON or SARIF, and keeps only where each key is (research R42).

The report may hold the keys themselves, the lines around them, and names, addresses and messages
of people. The key is looked at only to make sure that it is in nothing we keep.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

from django.core.exceptions import ValidationError

from inventory.importers import ImportFormatError, clean_text, decode_upload
from inventory.scanners import listed, read_json, record_of

MAX_BYTES = 10 * 1024 * 1024
MOST = 5_000
RULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
COMMIT = re.compile(r"[0-9a-f]{7,64}")
OUTSIDE = re.compile(r"^([A-Za-z]:|[/\\~]|file:)|(^|[/\\])\.\.([/\\]|$)")
EMAIL = re.compile(r"[^\s/@]+@[^\s/@]+\.[^\s/@]+")
REDACTED = "REDACTED"  # what gitleaks writes in place of the key with --redact


@dataclass(frozen=True)
class Place:
    rule: str
    path: str
    line: int | None
    commit: str
    day: date | None
    # The path as it came, to recognise the same place when ``path`` had to be left empty. It goes
    # into a keyed fingerprint and is never stored.
    raw_path: str


@dataclass(frozen=True)
class Reading:
    places: list[Place]
    unreadable: int
    redacted: bool  # False: the report had the keys in it


def _path(value: str, secret: str) -> str:
    """The path inside the repository, or nothing if it says more than where the file is."""
    path = clean_text(value, 300).replace("\\", "/")
    if OUTSIDE.search(value):
        path = path.rstrip("/").rpartition("/")[2]  # a folder of somebody's computer
    if (secret and secret in value) or EMAIL.search(path):
        return ""
    return path


def _place(*, rule, path, line, commit, day, secret) -> Place:
    rule, commit = str(rule or ""), str(commit or "").lower()
    if not RULE.fullmatch(rule) or (secret and secret in rule):
        raise ValueError("no rule")
    if not isinstance(path, str) or not path:
        raise ValueError("no file")
    if commit and not COMMIT.fullmatch(commit):
        raise ValueError("no commit")
    try:
        when = date.fromisoformat(str(day or "")[:10])
    except ValueError:
        when = None
    known_line = isinstance(line, int) and 0 < line < 2**31
    return Place(rule, _path(path, secret), line if known_line else None, commit, when, path)


def _secret(value) -> str:
    """The key itself when the report has it, or nothing."""
    text = value if isinstance(value, str) else ""
    return "" if text == REDACTED else text


def _from_json(item: dict) -> tuple[Place, bool]:
    secret = _secret(item.get("Secret"))
    place = _place(
        rule=item.get("RuleID"),
        path=item.get("File"),
        line=item.get("StartLine"),
        commit=item.get("Commit"),
        day=item.get("Date"),
        secret=secret,
    )
    return place, bool(secret)


def _from_sarif(item: dict) -> tuple[Place, bool]:
    first = next(iter(listed(item.get("locations"))), None)
    physical = record_of(record_of(first).get("physicalLocation"))
    region = record_of(physical.get("region"))
    prints = record_of(item.get("partialFingerprints"))
    secret = _secret(record_of(region.get("snippet")).get("text"))
    place = _place(
        rule=item.get("ruleId"),
        path=record_of(physical.get("artifactLocation")).get("uri"),
        line=region.get("startLine"),
        commit=prints.get("commitSha"),
        day=prints.get("date"),
        secret=secret,
    )
    return place, bool(secret)


def _results(document) -> tuple[list, object]:
    """The results in the file and what reads each one."""
    if isinstance(document, list):
        if document and "RuleID" not in record_of(document[0]):
            raise ValidationError("This is not a report of gitleaks.")
        return document, _from_json
    results = []
    runs = listed(record_of(document).get("runs"))
    for run in runs:
        driver = record_of(record_of(record_of(run).get("tool")).get("driver"))
        if str(driver.get("name")).lower() != "gitleaks":
            raise ValidationError("We read reports of gitleaks only, in JSON or SARIF.")
        results += listed(record_of(run).get("results"))
    if not runs:
        raise ValidationError("This is not a report of gitleaks.")
    return results, _from_sarif


def read(data: bytes) -> Reading:
    if len(data) > MAX_BYTES:
        raise ValidationError(f"The file is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    try:
        document = read_json(decode_upload(data).getvalue())
    except ImportFormatError as exc:
        raise ValidationError(str(exc)) from None
    results, reader = _results(document)
    if len(results) > MOST:
        raise ValidationError(
            f"The report has more than {MOST:,} results, which is usually test data or a folder of "
            "other people's code. Tell gitleaks to skip it, or make one report per repository."
        )
    places, unreadable, redacted = [], 0, True
    for item in results:
        try:
            place, has_secret = reader(record_of(item))
        except ValueError:
            unreadable += 1  # never what it said
        else:
            places.append(place)
            redacted = redacted and not has_secret
    return Reading(places, unreadable, redacted)
