"""Package names: reading dependency files as data, comparing with whole public lists, advice."""

import base64
import hashlib
import io
import json
import tarfile
import time
from datetime import timedelta

import pytest
import requests
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from orgs.models import Membership
from packages import lists, reading, services, tasks
from packages.models import PackageBucket, PackageChoice, PackageFile, PackageList, PackageName
from packages.reading import FileError, Kind, read
from packages.resemblance import Popular
from remediation.models import Finding

pytestmark = pytest.mark.django_db

ANALYST = Membership.Role.ANALYST


# --- Reading --------------------------------------------------------------------------------------


def test_requirements_are_read_and_paths_options_and_addresses_are_not_names():
    text = b"""# comment
Django==5.2.9 \\
    --hash=sha256:00
zope.interface[test] >= 5 ; python_version > "3"  # why
requests
tool @ https://example.com/tool.zip
./local/folder
-e .
git+https://example.com/x.git#egg=x
-r more.txt
!!nonsense
two words
"""
    contents = read(Kind.REQUIREMENTS, text)
    assert contents.names == {
        "django": "public",
        "zope-interface": "public",
        "requests": "public",
        "tool": "local",
    }
    assert contents.skipped == 2
    assert contents.notes == ["other-files"]


@pytest.mark.parametrize(
    ("option", "source"),
    [
        ("--extra-index-url https://packages.example.com/simple", "mixed"),
        ("--extra-index-url=https://packages.example.com/simple", "mixed"),
        ("--index-url https://packages.example.com/simple", "own"),
        ("-i https://pypi.org/simple", "public"),
    ],
)
def test_where_pip_looks_decides_the_source(option, source):
    assert read(Kind.REQUIREMENTS, f"{option}\nacme-rates\n".encode()).names == {
        "acme-rates": source
    }


def test_pyproject_knows_projects_groups_uv_and_poetry():
    text = b"""
[project]
dependencies = ["httpx>=1", "acme-rates", "acme-here"]
[project.optional-dependencies]
pdf = ["reportlab"]
[dependency-groups]
dev = ["pytest", {include-group = "docs"}]
[build-system]
requires = ["hatchling"]
[tool.uv.sources]
acme_rates = {index = "acme"}
acme-here = {workspace = true}
[[tool.uv.index]]
name = "acme"
url = "https://packages.example.com/simple"
explicit = true
[tool.poetry.dependencies]
python = "^3.12"
rich = "^13"
[tool.poetry.group.dev.dependencies]
acme-lint = {version = "*", source = "acme"}
"""
    assert read(Kind.PYPROJECT, text).names == {
        "httpx": "public",
        "acme-rates": "own",
        "acme-here": "local",
        "reportlab": "public",
        "pytest": "public",
        "hatchling": "public",
        "rich": "public",
        "acme-lint": "own",
    }


@pytest.mark.parametrize(
    ("table", "source"),
    [
        ('[[tool.uv.index]]\nurl = "https://p.example.com/"', "own"),
        (
            '[tool.uv]\nindex-strategy = "unsafe-best-match"\n'
            '[[tool.uv.index]]\nurl = "https://p.example.com/"',
            "mixed",
        ),
        ('[[tool.poetry.source]]\nname = "acme"\nurl = "https://p.example.com/"', "own"),
        ('[[tool.poetry.source]]\nname = "acme"\npriority = "supplemental"', "mixed"),
        ('[[tool.poetry.source]]\nname = "acme"\npriority = "explicit"', "public"),
        (
            '[[tool.poetry.source]]\nname = "acme"\n[[tool.poetry.source]]\nname = "PyPI"',
            "mixed",
        ),
    ],
)
def test_uv_and_poetry_indexes(table, source):
    text = f'[project]\ndependencies = ["acme-rates"]\n{table}\n'
    assert read(Kind.PYPROJECT, text.encode()).names == {"acme-rates": source}


def test_python_lock_files_say_where_each_package_came_from():
    uv = b"""
[[package]]
name = "requests"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "acme-rates"
source = { registry = "https://packages.example.com/simple" }
[[package]]
name = "app"
source = { virtual = "." }
"""
    assert read(Kind.UV_LOCK, uv).names == {
        "requests": "public",
        "acme-rates": "own",
        "app": "local",
    }
    poetry = b"""
[[package]]
name = "requests"
[[package]]
name = "acme-rates"
[package.source]
type = "legacy"
url = "https://packages.example.com/simple"
"""
    assert read(Kind.POETRY_LOCK, poetry).names == {"requests": "public", "acme-rates": "own"}


def test_package_json_uses_the_real_name_and_skips_local_folders():
    data = {
        "dependencies": {
            "react": "^19",
            "old-react": "npm:react-old@16",
            "scoped": "npm:@acme/ui@^1.0",
            "here": "workspace:*",
            "mine": "acme/mine",
            "bad name": "1",
        },
        "devDependencies": {"vite": "*"},
    }
    contents = read(Kind.PACKAGE_JSON, json.dumps(data).encode())
    assert contents.names == {
        "react": "public",
        "react-old": "public",
        "@acme/ui": "public",
        "here": "local",
        "mine": "local",
        "vite": "public",
    }
    assert contents.skipped == 1


def test_package_lock_old_and_new():
    own = "https://npm.example.com/{0}/-/{0}-1.0.0.tgz"
    new = {
        "packages": {
            "": {"name": "app"},
            "apps/web": {"name": "web"},
            "node_modules/web": {"resolved": "apps/web", "link": True},
            "node_modules/a": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
            "node_modules/a/node_modules/@s/b": {"resolved": own.format("b")},
            "node_modules/c": {"name": "real-c"},
            "node_modules/d": {"resolved": "git+ssh://git@github.com/x/d.git#1"},
            "node_modules/e": {"inBundle": True},
        }
    }
    assert read(Kind.PACKAGE_LOCK, json.dumps(new).encode()).names == {
        "a": "public",
        "@s/b": "own",
        "real-c": "public",
        "d": "local",
        "e": "local",
    }
    old = {
        "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "npm:real-b@1.0.0"}}},
            "c": {"version": "file:../c"},
        }
    }
    assert read(Kind.PACKAGE_LOCK, json.dumps(old).encode()).names == {
        "a": "public",
        "real-b": "public",
        "c": "local",
    }


@pytest.mark.parametrize(
    ("kind", "data"),
    [
        (Kind.PACKAGE_JSON, b"[" * 100_000),
        (Kind.PACKAGE_JSON, b'{"a": ' * 100_000),
        (Kind.PACKAGE_JSON, b"[]"),
        (Kind.PACKAGE_JSON, b'{"dependencies": ["a"]}'),
        (Kind.PACKAGE_LOCK, b"[1]"),
        (Kind.PACKAGE_LOCK, b'{"packages": {"node_modules/a": 1}}'),
        (Kind.PYPROJECT, b"a = " + b"[" * 100_000),
        (Kind.PYPROJECT, b'[project]\ndependencies = "x"\n[tool]\nuv = 1\npoetry = [1]'),
        (Kind.UV_LOCK, b"package = 1"),
        (Kind.REQUIREMENTS, b"\xff\xfe\x00"),
        (Kind.REQUIREMENTS, b"\x00" * 1000),
        (Kind.REQUIREMENTS, b""),
        (Kind.REQUIREMENTS, b"a" * (reading.MAX_BYTES + 1)),
        (Kind.REQUIREMENTS, b"\n".join(b"p%d" % i for i in range(reading.MAX_NAMES + 1))),
    ],
)
def test_hostile_or_wrong_files_are_refused(kind, data):
    with pytest.raises(FileError):
        read(kind, data)


def test_long_lines_are_read_quickly():
    start = time.monotonic()
    for text in ("a-" * 500_000, "https://" * 100_000, " #" * 500_000, "https://a:" * 100_000):
        read(Kind.REQUIREMENTS, f"django\n{text}\n".encode())
    assert time.monotonic() - start < 3


def test_a_password_in_an_address_is_noticed_and_a_variable_is_not():
    line = "--index-url https://user:{}@packages.example.com/simple\nacme-rates\n"
    assert "password" in read(Kind.REQUIREMENTS, line.format("hunter2").encode()).notes
    assert read(Kind.REQUIREMENTS, line.format("${TOKEN}").encode()).notes == []


def test_the_kind_is_told_from_the_name():
    assert reading.kind_of("C:\\x\\requirements-dev.txt") == Kind.REQUIREMENTS
    assert reading.kind_of("package-lock.json") == Kind.PACKAGE_LOCK
    assert reading.kind_of("photo.png") == ""


# --- The public lists -----------------------------------------------------------------------------


class Web:
    """The public lists, as their publishers serve them, and what was asked."""

    def __init__(self, pypi=("Requests", "django", "zope.interface"), npm=("react", "@babel/core")):
        self.pypi, self.npm, self.version, self.asked = list(pypi), list(npm), "1.0.0", []
        self.host = "https://registry.npmjs.org"
        self.spoil = b""

    def _tarball(self, member, text):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            info = tarfile.TarInfo(member)
            info.size = len(text)
            tar.addfile(info, io.BytesIO(text))
        return out.getvalue()

    def fetch(self, url, *, accept="*/*"):
        self.asked.append(url)
        if url == "https://pypi.org/simple/":
            body = {"meta": {}, "projects": [{"_last-serial": 1, "name": n} for n in self.pypi]}
            return io.BytesIO(json.dumps(body, separators=(",", ":")).encode())
        if "top-pypi" in url:
            rows = [{"download_count": 9, "project": n} for n in ("requests", "django")]
            return io.BytesIO(json.dumps({"rows": rows}).encode())
        if "names" in url:
            data = self._tarball("package/names.json", json.dumps(self.npm, indent=2).encode())
        else:
            text = b"export const topDownload = [\n  'react',\n  'lodash'\n]\n"
            data = self._tarball("package/lib/top-download.js", text)
        if url.endswith("/latest"):
            digest = base64.b64encode(hashlib.sha512(data).digest()).decode()
            tarball = url.removesuffix("latest").replace("https://registry.npmjs.org", self.host)
            dist = {"tarball": f"{tarball}-/x.tgz", "integrity": f"sha512-{digest}"}
            return io.BytesIO(json.dumps({"version": self.version, "dist": dist}).encode())
        return io.BytesIO(data + self.spoil)


def test_whole_lists_are_kept_small_and_answer(django_assert_max_num_queries):
    web = Web()
    assert lists.look_up("pypi", ["requests"]) == {}  # never read: not known
    assert lists.sync("pypi", fetch=web.fetch).error == ""
    assert lists.sync("npm", fetch=web.fetch).error == ""
    with django_assert_max_num_queries(2):
        found = lists.look_up("pypi", ["requests", "zope-interface", "acme-rates"])
    assert found == {"requests": True, "zope-interface": True, "acme-rates": False}
    assert lists.look_up("npm", ["@babel/core", "@acme/ui"]) == {
        "@babel/core": True,
        "@acme/ui": False,
    }
    assert PackageBucket.objects.count() == 512
    assert PackageList.objects.get(pk="npm").popular == "react\nlodash"
    # Whole files only: no address holds the name of a package anybody uses.
    assert not [url for url in web.asked if "acme" in url or "babel" in url or "requests" in url]


def test_names_are_found_across_the_pieces_a_list_is_read_in():
    names = [f"package-{i}" for i in range(60_000)]
    lists.sync("pypi", fetch=Web(pypi=names).fetch)
    assert PackageList.objects.get(pk="pypi").names == 60_000
    assert set(lists.look_up("pypi", names).values()) == {True}


def test_only_names_that_came_after_the_first_reading_are_new(monkeypatch):
    web = Web()
    lists.sync("pypi", fetch=web.fetch)
    assert lists.look_up("pypi", ["django"]) == {"django": True}
    web.pypi.append("fresh")
    lists.sync("pypi", fetch=web.fetch)
    today = timezone.localdate()
    assert lists.look_up("pypi", ["django", "fresh"]) == {"django": True, "fresh": today}
    monkeypatch.setattr(timezone, "localdate", lambda: today + timedelta(days=31))
    assert lists.look_up("pypi", ["fresh"]) == {"fresh": True}


def test_an_unchanged_npm_list_is_not_downloaded_again():
    web = Web()
    lists.sync("npm", fetch=web.fetch)
    web.asked.clear()
    lists.sync("npm", fetch=web.fetch)
    assert not [url for url in web.asked if "names" in url and url.endswith(".tgz")]


@pytest.mark.parametrize("problem", ["offline", "shrunk", "spoiled", "elsewhere", "not json"])
def test_a_bad_answer_keeps_the_list_we_have(problem):
    web = Web(npm=[f"p{i}" for i in range(20)])
    lists.sync("npm", fetch=web.fetch)
    web.version, fetch = "1.0.1", web.fetch
    if problem == "offline":

        def fetch(url, **kwargs):
            raise requests.ConnectionError("no route")

    elif problem == "shrunk":
        web.npm = web.npm[:5]
    elif problem == "spoiled":
        web.spoil = b"x"
    elif problem == "elsewhere":
        web.host = "https://evil.example"
    else:

        def fetch(url, **kwargs):
            return io.BytesIO(b"<html>")

    known = lists.sync("npm", fetch=fetch)
    assert known.error
    assert known.version == "1.0.0"
    assert lists.look_up("npm", ["p19", "q"]) == {"p19": True, "q": False}


# --- Names that resemble others -------------------------------------------------------------------


def test_one_slip_from_a_popular_name():
    popular = Popular(["requests", "boto3", "react", "cross-env", "lodash", "flask", "flasks"])
    for name, like in {
        "reqeusts": "requests",
        "request": "requests",
        "requestss": "requests",
        "crossenv": "cross-env",
        "lodahs": "lodash",
        "requests": "",
        "flasks": "",  # popular itself
        "boto": "",
        "boto2": "",
        "ract": "",  # too short to tell
        "acme-rates": "",
    }.items():
        assert popular.resembled(name) == like


# --- Results, page and permissions ----------------------------------------------------------------


def add(org, user, text, kind=Kind.REQUIREMENTS, project="Shop", own_index=False):
    return services.add_file(
        org, project=project, kind=kind, data=text.encode(), own_index=own_index, user=user
    )


@pytest.fixture
def shop(member):
    """An analyst, their organization and the public lists already read."""
    user, org, _ = member(role=ANALYST)
    web = Web()
    for ecosystem in ("pypi", "npm"):
        lists.sync(ecosystem, fetch=web.fetch)
    return user, org, web


def verdicts(org):
    return dict(PackageName.objects.filter(file__organization=org).values_list("name", "verdict"))


def test_each_name_gets_its_verdict(shop):
    user, org, web = shop
    web.pypi += ["djnago", "fresh"]
    services.refresh("pypi", fetch=web.fetch)
    add(org, user, "requests\ndjnago\nfresh\nacme-rates\n")
    assert verdicts(org) == {
        "requests": "found",
        "djnago": "typo",
        "fresh": "new",
        "acme-rates": "missing",
    }
    add(org, user, "--extra-index-url https://p.example.com\nacme-rates\n")
    assert verdicts(org) == {"acme-rates": "mixed"}  # the same file of the same project
    add(org, user, "acme-rates\n", own_index=True)
    assert verdicts(org) == {"acme-rates": "own"}
    assert services.groups(org) == []


def test_private_javascript_packages_need_a_scope(shop):
    user, org, _ = shop
    entry = {"resolved": "https://npm.example.com/x/-/x-1.tgz"}
    data = {"packages": {"node_modules/acme-ui": entry, "node_modules/@acme/ui": entry}}
    add(org, user, json.dumps(data), Kind.PACKAGE_LOCK)
    assert verdicts(org) == {"acme-ui": "unscoped", "@acme/ui": "scope"}


def test_nothing_is_fine_before_the_list_is_read(client, member, settings):
    user, org, _ = member(role=ANALYST)
    settings.PYPI_NAMES_URL = settings.PYPI_POPULAR_URL = ""
    add(org, user, "requests\nacme-rates\n")
    assert set(verdicts(org).values()) == {"unknown"}
    client.force_login(user)
    page = client.get(reverse("packages:overview", args=[org.slug])).content.decode()
    assert "turned off on this server" in page
    assert "2 of 2 names could not be compared" in page
    assert services.used_ecosystems() == []


def test_the_first_file_fetches_the_list_and_then_it_is_daily(
    member, monkeypatch, django_capture_on_commit_callbacks
):
    user, org, _ = member(role=ANALYST)
    web = Web()
    sync = lists.sync
    monkeypatch.setattr(lists, "sync", lambda ecosystem: sync(ecosystem, fetch=web.fetch))
    assert tasks.refresh_lists() == []  # nobody uploaded anything: nothing is fetched
    with django_capture_on_commit_callbacks(execute=True):
        add(org, user, "requests\nacme-rates\n")
    assert verdicts(org) == {"requests": "found", "acme-rates": "missing"}
    assert not [url for url in web.asked if "npm" in url]
    assert tasks.refresh_lists() == []  # read a moment ago
    PackageList.objects.update(read_at=timezone.now() - timedelta(days=1))
    web.pypi.append("acme-rates")
    assert tasks.refresh_lists() == ["pypi"]
    assert verdicts(org)["acme-rates"] == "new"


def test_the_page_from_upload_to_fix(client, shop):
    user, org, _ = shop
    client.force_login(user)
    url = reverse("packages:overview", args=[org.slug])
    text = (
        b"--index-url https://bob:hunter2@pypi.org/simple\nacme-rates\ndjnago\ndjangoo\nrequests\n"
    )
    response = client.post(
        reverse("packages:file_add", args=[org.slug]),
        {"project": "Shop", "kind": "", "file": SimpleUploadedFile("requirements.txt", text)},
        follow=True,
    )
    page = response.content.decode()
    assert "Packages in it: 4" in page
    assert "Names that do not exist in public" in page
    assert "Password inside" in page
    assert "Did someone mean <code>django</code>?" in page
    stored = " ".join(
        str(value)
        for model in (PackageFile, PackageName, AuditEvent)
        for row in model.objects.values()
        for value in row.values()
    )
    assert "hunter2" not in page + stored
    assert "acme-rates" not in str(list(AuditEvent.objects.values()))
    assert not Finding.objects.filter(organization=org).exists()
    client.post(
        reverse("packages:file_add", args=[org.slug]),
        {"project": "Shop", "kind": "requirements", "text": "requests"},
    )
    assert "needs a look today" in client.get(url).content.decode()
    client.post(reverse("packages:file_delete", args=[org.slug, PackageFile.objects.get().pk]))
    assert not PackageName.objects.exists()


def test_a_person_can_say_a_name_is_right_but_not_a_missing_one(client, shop):
    user, org, web = shop
    web.pypi.append("djnago")
    services.refresh("pypi", fetch=web.fetch)
    file = add(org, user, "djnago\nacme-rates\n")
    client.force_login(user)
    for name in file.names.all():
        client.post(reverse("packages:name_confirm", args=[org.slug, name.pk]))
    choice = PackageChoice.objects.get()
    assert choice.name == "djnago"
    assert [verdict.key for verdict, _ in services.groups(org)] == ["missing"]
    client.post(reverse("packages:choice_delete", args=[org.slug, choice.pk]))
    assert [verdict.key for verdict, _ in services.groups(org)] == ["missing", "typo"]


def test_only_members_with_the_role_change_anything(client, shop, member):
    user, org, _ = shop
    file = add(org, user, "acme-rates\n")
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    stranger, other, _ = member(role=ANALYST)
    name = file.names.get()
    client.force_login(viewer)
    assert client.get(reverse("packages:overview", args=[org.slug])).status_code == 200
    remove = reverse("packages:file_delete", args=[org.slug, file.pk])
    assert client.post(remove).status_code == 403
    client.force_login(stranger)
    assert client.get(reverse("packages:overview", args=[org.slug])).status_code == 404
    for view, pk in (("file_delete", file.pk), ("name_confirm", name.pk)):
        path = reverse(f"packages:{view}", args=[other.slug, pk])
        assert client.post(path).status_code == 404
    assert PackageFile.objects.filter(pk=file.pk).exists()


@pytest.mark.parametrize("change", [{"project": " "}, {"kind": "exe"}, {"kind": Kind.PACKAGE_JSON}])
def test_incomplete_or_wrong_uploads_are_refused(shop, change):
    user, org, _ = shop
    with pytest.raises(ValidationError):
        add(org, user, "requests\n", **change)
    assert not PackageFile.objects.exists()


def test_limits(shop, monkeypatch):
    user, org, _ = shop
    monkeypatch.setattr(services, "MAX_FILES", 1)
    add(org, user, "requests\n")
    add(org, user, "django\n")  # replaces it
    with pytest.raises(ValidationError, match="Remove one"):
        add(org, user, "requests\n", project="Other")
    monkeypatch.setattr(services, "FILES_PER_HOUR", 1)
    with pytest.raises(ValidationError, match="Too many"):
        add(org, user, "requests\n")


def test_training_files_are_compared_with_a_recording(member):
    from packages.training import record_training_packages

    user, org, _ = member(role=ANALYST)
    org.is_training = True
    org.save()
    assert record_training_packages(org, user)
    assert not record_training_packages(org, user)
    found = [verdict.key for verdict, _ in services.groups(org)]
    assert found == ["mixed", "missing", "typo", "new", "scope"]
    assert not PackageList.objects.exists()
    assert services.used_ecosystems() == []
