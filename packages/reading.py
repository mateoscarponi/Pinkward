"""Read the package names out of a dependency file (research R30).

The file is untrusted text. It is read as data with ``json``, ``tomllib`` and short patterns:
nothing is installed, run or downloaded, and no other file it points to is opened. Addresses of
indexes may carry passwords, so they are looked at here and never returned.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .models import Ecosystem, PackageFile, PackageName

MAX_BYTES = 5 * 1024 * 1024
MAX_NAMES = 5000
MAX_LINE = 2000

Kind = PackageFile.Kind
Source = PackageName.Source
FILE_NAMES = {kind.label: kind for kind in Kind}
PUBLIC_HOSTS = {
    "pypi.org",
    "pypi.python.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
}

_PYTHON_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,213}")
_NPM_NAME = re.compile(r"(?:@[A-Za-z0-9~_.-]{1,100}/)?[A-Za-z0-9~_-][A-Za-z0-9~_.-]{0,212}")
# A password in an address, unless it is a variable such as ${TOKEN}, which is the right way.
_PASSWORD = re.compile(r"https?://[^/\s:@\"'$]{0,200}:[^/\s:@\"'$]{1,200}@")
_ALIAS = re.compile(r"npm:(@?[^@]{1,213})(?:@|$)")
_OPTION = re.compile(r"(--?[a-z][a-z-]*)(?:\s*=\s*|\s+|$)(.*)")


class FileError(ValueError):
    """The file cannot be read; the message is shown to the person."""


@dataclass
class Contents:
    names: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    skipped: int = 0

    def add(self, name: str, source: str) -> None:
        """A name two sources share keeps the riskier one."""
        order = (Source.LOCAL, Source.OWN, Source.PUBLIC, Source.MIXED)
        if name not in self.names and len(self.names) >= MAX_NAMES:
            raise FileError(f"The file has more than {MAX_NAMES} packages.")
        self.names[name] = max(self.names.get(name, Source.LOCAL), source, key=order.index)

    def note(self, key: str) -> None:
        if key not in self.notes:
            self.notes.append(key)


def kind_of(filename: str) -> str:
    """The kind of file its name says, or an empty text."""
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if re.fullmatch(r"[\w.-]{0,60}requirements[\w.-]{0,60}\.(txt|in)", name):
        return Kind.REQUIREMENTS
    return FILE_NAMES.get(name, "")


def normalize(ecosystem: str, name: str) -> str:
    """The one way a registry writes a name: PyPI treats ``A_b`` and ``a-b`` as the same."""
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == Ecosystem.PYPI else name


def read(kind: str, data: bytes) -> Contents:
    if len(data) > MAX_BYTES:
        raise FileError(f"The file is larger than {MAX_BYTES // (1024 * 1024)} MB.")
    contents = Contents()
    try:
        text = data.decode("utf-8-sig")
        READERS[kind](text, contents)
    except FileError:
        raise
    except (ValueError, RecursionError) as exc:  # not UTF-8, JSON or TOML, or nested to break us
        raise FileError(f"This does not look like a {Kind(kind).label} file.") from exc
    if not contents.names:
        raise FileError("No package was found in this file. Is it the right kind?")
    if _PASSWORD.search(text):
        contents.note("password")
    return contents


# --- Python ---------------------------------------------------------------------------------------


def _python(contents: Contents, requirement: object, source: str) -> None:
    """``requirement`` as in ``requests[socks]>=2 ; python_version > "3"``."""
    text = str(requirement).strip()[:MAX_LINE]
    match = _PYTHON_NAME.match(text)
    rest = text[match.end() :].lstrip() if match else ""
    if not match or match[0][-1] in "._-" or (rest and rest[0] not in "[=<>!~;@,(#"):
        contents.skipped += 1
        return
    address = rest.split("]", 1)[-1] if rest.startswith("[") else rest
    if address.lstrip().startswith("@"):
        source = Source.LOCAL
    contents.add(normalize(Ecosystem.PYPI, match[0]), source)


def _is_public(url: object) -> bool:
    try:
        return (urlsplit(str(url)).hostname or "") in PUBLIC_HOSTS
    except ValueError:
        return False


def _requirements(text: str, contents: Contents) -> None:
    requirements, index, extra = [], "", False
    for raw in text.replace("\\\r\n", " ").replace("\\\n", " ").splitlines():
        line = re.sub(r"(^|\s)#.*", "", raw[: MAX_LINE * 10]).strip()
        if not line:
            continue
        if line.startswith("-"):
            option = _OPTION.match(line)
            name, value = option.groups() if option else ("", "")
            if name in ("-i", "--index-url"):
                index = value
            elif name == "--extra-index-url":
                extra = True
            elif name == "--no-index":
                index = "none"
            elif name in ("-r", "--requirement", "-c", "--constraint"):
                contents.note("other-files")
        elif not re.match(r"[./~]|[A-Za-z]:\\|[a-z+]+://", line):  # a path or an address
            requirements.append(line)
    source = Source.PUBLIC
    if extra:
        source = Source.MIXED
        contents.note("extra-index")
    elif index and not _is_public(index):
        source = Source.OWN
    for line in requirements:
        _python(contents, line, source)


def _table(value: object, *path: str) -> dict:
    """The table at ``path``, or an empty one when the file has something else there."""
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, dict) else {}


def _rows(value: object) -> list[dict]:
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _items(value: object) -> list:
    return value if isinstance(value, list) else []


def _pin(value: object) -> str:
    """Where uv or Poetry takes one package from, when the file says so for it."""
    options = _rows(value) if isinstance(value, list) else [value]
    pins = set()
    for option in options:
        if not isinstance(option, dict):
            continue
        index = option.get("index") or option.get("source")
        if index:
            pins.add(Source.PUBLIC if str(index).lower() == "pypi" else Source.OWN)
        elif option.keys() & {"path", "git", "url", "workspace", "file"}:
            pins.add(Source.LOCAL)
    return pins.pop() if len(pins) == 1 else ""


def _pyproject(text: str, contents: Contents) -> None:
    data = tomllib.loads(text)
    project, uv, poetry = (
        _table(data, "project"),
        _table(data, "tool", "uv"),
        _table(data, "tool", "poetry"),
    )
    source = Source.PUBLIC
    # uv stops at the first index that has a name and asks its own ones before PyPI (R30.6).
    if any(
        not row.get("explicit") and not _is_public(row.get("url")) for row in _rows(uv.get("index"))
    ):
        mixes = str(uv.get("index-strategy", "")).startswith("unsafe")
        source = Source.MIXED if mixes else Source.OWN
    primary = [
        row
        for row in _rows(poetry.get("source"))
        if str(row.get("priority", "primary")).lower() != "explicit"
    ]
    if any(str(row.get("name", "")).lower() != "pypi" for row in primary):
        alone = all(
            str(row.get("name", "")).lower() != "pypi"
            and str(row.get("priority", "primary")).lower() == "primary"
            for row in primary
        )
        source = Source.OWN if alone else Source.MIXED
    if source == Source.MIXED:
        contents.note("extra-index")
    pins = {
        normalize(Ecosystem.PYPI, name): _pin(value)
        for name, value in _table(uv, "sources").items()
    }

    lists = [project.get("dependencies"), _table(data, "build-system").get("requires")]
    lists += _table(project, "optional-dependencies").values()
    lists += _table(data, "dependency-groups").values()
    for requirement in (item for each in lists for item in _items(each)):
        if isinstance(requirement, dict):
            continue  # {include-group = "..."}: that group is read on its own
        name = _PYTHON_NAME.match(str(requirement))
        pin = pins.get(normalize(Ecosystem.PYPI, name[0])) if name else ""
        _python(contents, requirement, pin or source)

    tables = [_table(poetry, "dependencies"), _table(poetry, "dev-dependencies")]
    tables += [_table(group, "dependencies") for group in _table(poetry, "group").values()]
    for name, value in (item for table in tables for item in table.items()):
        if name.lower() != "python":
            _python(contents, name, _pin(value) or source)


def _python_lock(text: str, contents: Contents) -> None:
    """``poetry.lock`` and ``uv.lock``: every package with the place it was taken from."""
    for row in _rows(tomllib.loads(text).get("package")):
        origin = _table(row, "source")
        address = origin.get("registry") or (
            origin.get("url") if origin.get("type") == "legacy" else ""
        )
        if address:
            source = Source.PUBLIC if _is_public(address) else Source.OWN
        else:
            source = Source.LOCAL if origin else Source.PUBLIC
        _python(contents, row.get("name", ""), source)


# --- JavaScript -----------------------------------------------------------------------------------


def _npm(contents: Contents, name: object, source: str) -> None:
    if isinstance(name, str) and _NPM_NAME.fullmatch(name):
        contents.add(name, source)
    else:
        contents.skipped += 1


def _package_json(text: str, contents: Contents) -> None:
    data = json.loads(text)
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, wanted in _table(data, key).items():
            wanted, source = str(wanted), Source.PUBLIC
            alias = _ALIAS.match(wanted)
            if alias:  # another name for a package: the real one counts
                name = alias[1]
            elif ":" in wanted or "/" in wanted:  # workspace:, file:, git addresses, user/repo
                source = Source.LOCAL
            _npm(contents, name, source)


def _resolved(address: object) -> str:
    if not address or _is_public(address):
        return Source.PUBLIC
    # Registries serve tarballs under "/-/" (GitHub's under "/download/"); the rest are links.
    text = str(address)
    registry = text.startswith("http") and ("/-/" in text or "npm.pkg.github.com/" in text)
    return Source.OWN if registry else Source.LOCAL


def _locked(data: dict) -> Iterator[tuple[object, dict]]:
    """Every package of a lock file: version 2 and 3 list them flat, version 1 nests them."""
    if "packages" in data:
        for path, entry in _table(data, "packages").items():
            if "node_modules/" in path and isinstance(entry, dict) and not entry.get("link"):
                yield entry.get("name") or path.rsplit("node_modules/", 1)[-1], entry
        return
    waiting = [_table(data, "dependencies")]
    while waiting:
        for name, entry in waiting.pop().items():
            if isinstance(entry, dict):
                yield name, entry
                waiting.append(_table(entry, "dependencies"))


def _package_lock(text: str, contents: Contents) -> None:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise FileError("This does not look like a package-lock.json file.")
    for name, entry in _locked(data):
        # A bundled package arrives inside another one: nobody asks a registry for it.
        inside = entry.get("inBundle") or entry.get("bundled")
        version = str(entry.get("version", ""))
        alias = _ALIAS.match(version)
        address = entry.get("resolved") or (version if ":" in version and not alias else "")
        source = Source.LOCAL if inside else _resolved(address)
        _npm(contents, alias[1] if alias else name, source)


READERS = {
    Kind.REQUIREMENTS: _requirements,
    Kind.PYPROJECT: _pyproject,
    Kind.POETRY_LOCK: _python_lock,
    Kind.UV_LOCK: _python_lock,
    Kind.PACKAGE_JSON: _package_json,
    Kind.PACKAGE_LOCK: _package_lock,
}
