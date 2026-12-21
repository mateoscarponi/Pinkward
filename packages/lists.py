"""The whole list of names of each public registry, fetched whole and kept small (research R30).

Asking a registry about one name would tell it which packages an organization uses, private names
included. So every name of the registry is fetched, the same file for everybody, and compared here.
Millions of names are kept as six bytes each: the first byte of a hash picks one of 256 rows and
the other five are stored in order. A name that does not exist is taken for one that does once in
tens of millions. The rows live in the database: the web server and the worker share no disk.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import tarfile
import tempfile
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from datetime import date, timedelta
from typing import BinaryIO
from urllib.parse import urlsplit

import requests
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .models import Ecosystem, PackageBucket, PackageList
from .reading import normalize

NEW_DAYS = 30
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
MAX_LIST_BYTES = 600 * 1024 * 1024  # npm's list is 126 MB once decompressed (2026-12)
SIZE = 5  # bytes of each hash in a bucket
DATED = SIZE + 2  # and with the day it appeared, counted from this one
DAY_ZERO = date(2026, 1, 1)
SIMPLE_JSON = "application/vnd.pypi.simple.v1+json"
# Patterns and not a JSON parser: these files are read a piece at a time, in little memory.
PYPI_NAME = re.compile(rb'"name"\s*:\s*"([A-Za-z0-9._-]{1,214})"')
NPM_NAME = re.compile(rb'"([^"\\\s,]{1,214})"')
NPM_POPULAR_NAME = re.compile(rb"'([^'\\\s,]{1,214})'")

Fetch = Callable[..., BinaryIO]


class ListError(Exception):
    pass


def download(url: str, *, accept: str = "*/*") -> BinaryIO:
    """The file at ``url``, on disk while it is read and gone once closed."""
    headers = {"User-Agent": settings.OUTBOUND_USER_AGENT, "Accept": accept}
    target = tempfile.TemporaryFile()  # noqa: SIM115 - the caller closes it
    try:
        with requests.get(url, headers=headers, timeout=(10, 120), stream=True) as response:
            response.raise_for_status()
            for chunk in response.iter_content(1 << 16):
                target.write(chunk)
                if target.tell() > MAX_DOWNLOAD_BYTES:
                    raise ListError("the file is unexpectedly large")
    except BaseException:
        target.close()
        raise
    target.seek(0)
    return target


def _scan(source: BinaryIO, pattern: re.Pattern[bytes]) -> Iterator[str]:
    """Every name ``pattern`` finds, reading a piece at a time."""
    rest, read = b"", 0
    while chunk := source.read(1 << 20):
        read += len(chunk)
        if read > MAX_LIST_BYTES:
            raise ListError("the list is unexpectedly large")
        rest += chunk
        end = 0
        for match in pattern.finditer(rest):
            end = match.end()
            yield match[1].decode("utf-8", "replace")
        rest = rest[max(end, len(rest) - 1024) :]  # a name may be cut between two pieces


def _npm_package(url: str, fetch: Fetch) -> tuple[str, str, str]:
    """Version, address and hash of the newest file of a list published as an npm package."""
    with fetch(url, accept="application/json") as answer:
        data = json.load(answer)
    dist = data["dist"]
    tarball, integrity = str(dist["tarball"]), str(dist["integrity"])
    if urlsplit(tarball).scheme != "https" or urlsplit(tarball).netloc != urlsplit(url).netloc:
        raise ListError("the list points to another site")
    if not integrity.startswith("sha512-"):
        raise ListError("the list has no hash to check it with")
    return str(data["version"])[:40], tarball, integrity


def _npm_names(address: str, integrity: str, member: str, pattern, fetch: Fetch) -> Iterator[str]:
    """The names in one file of an npm package, which is checked first and never unpacked."""
    with fetch(address) as archive:
        digest = hashlib.file_digest(archive, "sha512").digest()
        if base64.b64encode(digest).decode() != integrity.removeprefix("sha512-"):
            raise ListError("the list does not match its hash")
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r:gz") as tar:
            for item in tar:
                if item.name == member and item.isfile():
                    yield from _scan(tar.extractfile(item), pattern)
                    return
    raise ListError("the list is not where it used to be")


def _hash(name: str) -> tuple[int, bytes]:
    digest = hashlib.blake2b(name.encode(), digest_size=SIZE + 1).digest()
    return digest[0], digest[1:]


def _pieces(data: bytes, size: int) -> Iterator[bytes]:
    return (data[at : at + size] for at in range(0, len(data), size))


def _day(moment: date) -> bytes:
    return (moment - DAY_ZERO).days.to_bytes(2, "big")


def _store(known: PackageList, names: Iterable[str], version: str) -> None:
    today = timezone.localdate()
    parts = [bytearray() for _ in range(256)]
    for name in names:
        number, rest = _hash(name)
        parts[number] += rest
    count = sum(len(part) for part in parts) // SIZE
    if not count or count < known.names * 0.9:
        raise ListError(f"the list shrank from {known.names} to {count} names")
    oldest = _day(max(today - timedelta(days=NEW_DAYS), DAY_ZERO))
    with transaction.atomic():
        for number, part in enumerate(parts):
            bucket = PackageBucket.objects.filter(
                ecosystem=known.ecosystem, number=number
            ).first() or PackageBucket(ecosystem=known.ecosystem, number=number)
            now = set(_pieces(bytes(part), SIZE))
            recent = {
                item[:SIZE]: item[SIZE:]
                for item in _pieces(bytes(bucket.recent), DATED)
                if item[SIZE:] >= oldest and item[:SIZE] in now
            }
            if known.since:
                for item in now.difference(_pieces(bytes(bucket.names), SIZE)):
                    recent[item] = _day(today)
            bucket.names = b"".join(sorted(now))
            bucket.recent = b"".join(item + day for item, day in sorted(recent.items()))
            bucket.save()
        known.since = known.since or today
        known.read_at = timezone.now()
        known.names, known.version, known.error = count, version, ""
        known.save()


def _read_popular(ecosystem: str, fetch: Fetch) -> list[str]:
    if ecosystem == Ecosystem.PYPI:
        with fetch(settings.PYPI_POPULAR_URL, accept="application/json") as answer:
            rows = json.load(answer)["rows"]
        return [normalize(ecosystem, str(row["project"])) for row in rows]
    _, address, integrity = _npm_package(settings.NPM_POPULAR_URL, fetch)
    member = "package/lib/top-download.js"
    return list(_npm_names(address, integrity, member, NPM_POPULAR_NAME, fetch))


def _read_names(known: PackageList, fetch: Fetch) -> None:
    if known.ecosystem == Ecosystem.PYPI:
        with fetch(settings.PYPI_NAMES_URL, accept=SIMPLE_JSON) as source:
            names = (normalize(known.ecosystem, name) for name in _scan(source, PYPI_NAME))
            _store(known, names, "")
        return
    version, address, integrity = _npm_package(settings.NPM_NAMES_URL, fetch)
    if known.read_at and version == known.version:
        known.read_at, known.error = timezone.now(), ""
        known.save(update_fields=["read_at", "error"])
        return
    names = _npm_names(address, integrity, "package/names.json", NPM_NAME, fetch)
    _store(known, names, version)


FAILURES = (
    requests.RequestException,
    tarfile.TarError,
    OSError,
    EOFError,
    ValueError,
    KeyError,
    TypeError,
    ListError,
)


def names_url(ecosystem: str) -> str:
    return settings.PYPI_NAMES_URL if ecosystem == Ecosystem.PYPI else settings.NPM_NAMES_URL


def popular_url(ecosystem: str) -> str:
    return settings.PYPI_POPULAR_URL if ecosystem == Ecosystem.PYPI else settings.NPM_POPULAR_URL


def sync(ecosystem: str, *, fetch: Fetch = download) -> PackageList:
    """Read a registry's lists again. On any problem what we have stays, with the reason."""
    known, _ = PackageList.objects.get_or_create(ecosystem=ecosystem)
    problems = []
    if names_url(ecosystem):
        try:
            _read_names(known, fetch)
        except FAILURES as exc:
            problems.append(f"{exc.__class__.__name__}: {exc}")
            known.refresh_from_db()
    if popular_url(ecosystem):
        try:
            known.popular = "\n".join(_read_popular(ecosystem, fetch)[:25_000]) or known.popular
        except FAILURES as exc:
            problems.append(f"{exc.__class__.__name__}: {exc}")
    known.error = "; ".join(problems)[:255]
    known.save(update_fields=["popular", "error"])
    return known


def _find(data: bytes, wanted: bytes, size: int) -> bytes | None:
    """The entry that starts with ``wanted`` in a sorted row of entries of ``size`` bytes."""
    places = range(len(data) // size)
    at = bisect_left(places, wanted, key=lambda i: data[i * size : i * size + SIZE])
    entry = data[at * size : at * size + size]
    return entry if entry[:SIZE] == wanted else None


def look_up(ecosystem: str, names: Iterable[str]) -> dict[str, date | bool]:
    """For each name: False when the public list lacks it, the day it appeared when that was in
    the last ``NEW_DAYS`` days, True otherwise. Empty when the list was never read."""
    if not PackageList.objects.filter(ecosystem=ecosystem, read_at__isnull=False).exists():
        return {}
    wanted: dict[int, list[tuple[str, bytes]]] = defaultdict(list)
    for name in names:
        number, rest = _hash(name)
        wanted[number].append((name, rest))
    found: dict[str, date | bool] = {}
    oldest = timezone.localdate() - timedelta(days=NEW_DAYS)
    buckets = PackageBucket.objects.filter(ecosystem=ecosystem, number__in=list(wanted))
    for bucket in buckets.iterator(chunk_size=16):
        everything, recent = bytes(bucket.names), bytes(bucket.recent)
        for name, rest in wanted[bucket.number]:
            found[name] = _find(everything, rest, SIZE) is not None
            entry = found[name] and _find(recent, rest, DATED)
            if entry:
                day = DAY_ZERO + timedelta(days=int.from_bytes(entry[SIZE:], "big"))
                found[name] = day if day >= oldest else True
    return found
