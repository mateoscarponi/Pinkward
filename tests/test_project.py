"""The links to the project's site and repository, and the colours of the application."""

import re
from pathlib import Path

import pytest
from django.test import override_settings
from django.urls import reverse

from core import local_mode, project

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def copy(tmp_path, settings):
    """A made-up copy of the project in local mode, with nothing built and no git folder."""
    settings.BASE_DIR = tmp_path
    settings.LOCAL_MODE = True
    settings.REPOSITORY_URL = ""
    settings.SITE_URL = "http://localhost:8770/"
    return tmp_path


def _origin(folder: Path, url: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "config").write_text(
        f'[core]\n\tbare = false\n[remote "origin"]\n\turl = {url}\n\tfetch = +refs/*\n',
        encoding="utf-8",
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/example/pinkward.git",
        "https://github.com/example/pinkward",
        "git@github.com:example/pinkward.git",
    ],
)
def test_local_mode_links_to_the_repository_it_was_cloned_from(copy, url):
    _origin(copy / ".git", url)
    assert project.repository_url() == "https://github.com/example/pinkward"
    assert project.project_url() == "https://github.com/example/pinkward"


def test_a_worktree_reads_the_shared_folder(copy):
    _origin(copy / "main", "https://github.com/example/pinkward.git")
    (copy / "main" / "worktrees" / "wt").mkdir(parents=True)
    (copy / "main" / "worktrees" / "wt" / "commondir").write_text("../..\n", encoding="utf-8")
    (copy / ".git").write_text("gitdir: main/worktrees/wt\n", encoding="utf-8")
    assert project.repository_url() == "https://github.com/example/pinkward"


def test_no_link_to_other_hosts_or_without_git(copy):
    assert project.repository_url() == ""
    assert project.project_url() == ""
    _origin(copy / ".git", "https://git.example.org/pinkward.git")
    project._cloned_from.cache_clear()
    assert project.repository_url() == ""


def test_an_instance_shows_only_what_its_settings_say(copy, settings):
    settings.LOCAL_MODE = False
    settings.SITE_URL = ""
    _origin(copy / ".git", "https://github.com/example/pinkward.git")
    assert project.repository_url() == ""
    settings.REPOSITORY_URL = "https://github.com/example/fork/"
    assert project.repository_url() == "https://github.com/example/fork"
    settings.SITE_URL = "https://pinkward.example.org/"
    assert project.project_url() == "https://pinkward.example.org/"


def test_the_local_site_is_served_only_if_it_was_built(copy):
    assert local_mode.start_site() is None
    (copy / "site" / "dist").mkdir(parents=True)
    (copy / "site" / "dist" / "index.html").write_text("<h1>Pinkward</h1>", encoding="utf-8")
    assert project.project_url() == "http://localhost:8770/"


@pytest.mark.django_db
def test_every_page_links_to_the_project(client):
    links = {
        "SITE_URL": "https://pinkward.example.org/",
        "REPOSITORY_URL": "https://github.com/example/pinkward",
    }
    with override_settings(**links):
        text = client.get(reverse("home")).content.decode()
    assert 'href="https://pinkward.example.org/"' in text
    assert 'href="https://github.com/example/pinkward' in text
    with override_settings(SITE_URL="", REPOSITORY_URL=""):
        text = client.get(reverse("home")).content.decode()
    assert "github.com" not in text
    assert "About the project" not in text


def _colours(path: Path) -> dict[str, str]:
    root = re.search(r":root\s*\{(.*?)\n\}", path.read_text(encoding="utf-8"), re.S).group(1)
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-f]{6})", root))


def _luminance(colour: str) -> float:
    channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(a: str, b: str) -> float:
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_the_application_and_the_tutorial_share_readable_colours():
    app = _colours(ROOT / "static" / "css" / "app.css")
    tutorial = _colours(ROOT / "tutorial" / "assets" / "css" / "tutorial.css")
    assert {name: app[name] for name in tutorial if name in app} == {
        name: value for name, value in tutorial.items() if name in app
    }
    for surface in ("bg", "surface", "surface-2", "field"):
        for text in ("text", "text-2", "text-3", "accent", "red", "amber", "blue", "green", "gray"):
            assert _contrast(app[text], app[surface]) >= 4.5, (text, surface)
        assert _contrast(app["field-line"], app[surface]) >= 3, surface
    for tone in ("red", "amber", "blue", "green", "gray"):
        assert _contrast(app[tone], app[f"{tone}-bg"]) >= 4.5, tone
    assert _contrast(app["on-accent"], app["accent"]) >= 4.5
