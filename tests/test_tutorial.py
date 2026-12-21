"""The first-run tutorial: the header link and the integrity of its content."""

import importlib.util
import json
import re
from pathlib import Path

import pytest
from django.test import override_settings
from django.urls import reverse

pytestmark = pytest.mark.django_db

TUTORIAL = Path(__file__).resolve().parents[1] / "tutorial"


def _build_docs():
    spec = importlib.util.spec_from_file_location(
        "build_docs", TUTORIAL / "scripts" / "build_docs.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@override_settings(TUTORIAL_URL="http://localhost:8768/")
def test_the_tutorial_button_opens_the_lesson_of_the_screen(client, member):
    user, org, _ = member()
    client.force_login(user)
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert (
        b'class="button secondary small tutorial-link" href="http://localhost:8768/#/l/home"'
        in (response.content)
    )
    assert b'rel="noopener noreferrer"' in response.content
    response = client.get(reverse("remediation:list", args=[org.slug]))
    assert b'href="http://localhost:8768/#/l/problems"' in response.content
    response = client.get(reverse("orgs:list"))
    assert b'href="http://localhost:8768/#/l/welcome"' in response.content


@override_settings(TUTORIAL_URL="")
def test_no_tutorial_button_without_a_tutorial_address(client, member):
    user, org, _ = member(is_training=True)
    client.force_login(user)
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert b"tutorial-link" not in response.content
    assert b"Take the 5-minute tour" not in response.content


@override_settings(TUTORIAL_URL="http://localhost:8768/")
def test_a_training_organization_offers_the_five_minute_tour(client, member):
    user, org, _ = member(is_training=True)
    client.force_login(user)
    for url in (reverse("orgs:dashboard", args=[org.slug]), reverse("orgs:list")):
        response = client.get(url)
        assert b"Take the 5-minute tour" in response.content
        assert b'href="http://localhost:8768/#/tour"' in response.content


@override_settings(TUTORIAL_URL="http://localhost:8768/")
def test_a_real_organization_does_not_show_the_tour_card(client, member):
    user, org, _ = member(is_training=False)
    client.force_login(user)
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert b"Take the 5-minute tour" not in response.content
    assert b"tutorial-link" in response.content


def test_every_lesson_the_button_opens_exists_in_both_languages():
    from core import tutorial

    for lang in ("en", "es"):
        course = json.loads(
            (TUTORIAL / "content" / lang / "course.json").read_text(encoding="utf-8")
        )
        lessons = {lesson["id"] for lesson in course["lessons"]}
        assert tutorial.lessons() <= lessons, tutorial.lessons() - lessons


def test_the_button_maps_every_menu_screen_to_a_lesson():
    from core import navigation, tutorial

    for _group, items in navigation.SECTIONS:
        for _label, name, namespace, url_names in items:
            url_name = name.split(":")[1]
            assert tutorial.lesson_for(namespace, url_name), name
            for other in url_names:
                assert tutorial.lesson_for(namespace, other), (namespace, other)


def test_every_inventory_item_is_taught_and_every_reference_resolves():
    module = _build_docs()
    regions = json.loads((TUTORIAL / "media" / "captures" / "manifest.json").read_text())
    assert regions, "screenshots have a manifest of regions"
    for lang in ("en", "es"):
        assert module.problems(lang) == [], lang


def test_spanish_matches_english_and_keeps_the_app_labels():
    assert _build_docs().equivalence() == []


def test_the_plain_language_rules_catch_long_sentences_and_bare_acronyms():
    module = _build_docs()
    course = {"groups": [], "lessons": [], "paths": [], "whatsnew": []}
    glossary = [
        {"term": "DNS", "def": "The internet's phone book."},
        {"term": "VPN", "def": "A private tunnel uses [[DNS]] names. It has one door."},
        {"term": "long", "def": " ".join(["word"] * 16) + "."},
        {"term": "bare", "def": "A record of DNS."},
    ]
    found = module.language_problems(course, glossary, {})
    assert any("glossary long: more than 15 words" in problem for problem in found)
    assert any("glossary bare: DNS needs a glossary link" in problem for problem in found)
    assert not any("glossary VPN" in problem for problem in found)


def test_the_tutorial_never_mentions_the_search_engine_pinkward_dropped():
    # ADR 0020: Pinkward checks your networks itself and uses no outside search engine.
    dropped = "sho" + "dan"  # tests/test_outside.py: no code file may hold the name
    for path in TUTORIAL.rglob("*"):
        if path.is_file() and path.suffix in {
            ".md",
            ".json",
            ".js",
            ".css",
            ".html",
            ".py",
            ".vtt",
            ".txt",
        }:
            assert dropped not in path.read_text(encoding="utf-8").lower(), path


def test_the_tutorial_page_loads_nothing_from_other_sites():
    html = (TUTORIAL / "index.html").read_text(encoding="utf-8")
    assert "default-src 'none'" in html
    assert "http://" not in html.replace("http://localhost", "").lower()
    assert "https://" not in html
    for path in (TUTORIAL / "assets").rglob("*"):
        if path.suffix in {".js", ".css"}:
            text = path.read_text(encoding="utf-8")
            assert "https://" not in text, path
            assert "@import" not in text, path


def test_every_video_has_its_poster_captions_chapters_and_transcript():
    assert _build_docs().media_problems() == []


def _preview_app():
    spec = importlib.util.spec_from_file_location(
        "preview_app", TUTORIAL / "scripts" / "preview_app.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_preview_only_reaches_this_computer_and_documentation_addresses():
    allowed = _preview_app().allowed
    assert allowed("127.0.0.1")
    assert allowed("localhost")
    assert allowed("192.0.2.10")
    assert not allowed("www.example.com")
    assert not allowed("8.8.8.8")


def test_the_preview_refuses_a_database_it_did_not_make(monkeypatch):
    with pytest.raises(SystemExit, match="throwaway"):
        _preview_app().main(["127.0.0.1:8767"])


def test_a_card_may_link_to_its_screen_in_the_app():
    for lang in ("en", "es"):
        course = json.loads(
            (TUTORIAL / "content" / lang / "course.json").read_text(encoding="utf-8")
        )
        paths = [s["path"] for x in course["lessons"] for s in x["slides"] if "path" in s]
        assert paths
        assert all(path.startswith("/orgs/") for path in paths)


def test_the_course_follows_the_menu():
    from core import navigation

    course = json.loads((TUTORIAL / "content" / "en" / "course.json").read_text(encoding="utf-8"))
    menu = [str(group) for group, _items in navigation.SECTIONS if group]
    assert [group["menu"] for group in course["groups"] if group.get("menu")] == menu


def _luminance(hex_color: str) -> float:
    channels = [int(hex_color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(a: str, b: str) -> float:
    high, low = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_the_tutorial_text_colours_meet_wcag_aa():
    """The light Paper palette: every text colour on every surface it sits on."""
    css = (TUTORIAL / "assets" / "css" / "tutorial.css").read_text(encoding="utf-8")
    root = re.search(r":root\s*\{(.*?)\}", css, re.S).group(1)
    colours = dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})", root))
    assert "color-scheme: light" in root
    for fg in ("text", "text-2", "text-3", "accent-text", "blue", "amber", "red", "green", "gray"):
        for bg in ("bg", "surface", "surface-2", "field"):
            assert _contrast(colours[fg], colours[bg]) >= 4.5, (fg, bg)
    # A tone's text on its own tinted background: badges, feedback, the current lesson.
    for tone in ("red", "amber", "blue", "green", "gray"):
        assert _contrast(colours[tone], colours[f"{tone}-bg"]) >= 4.5, tone
    for bg in ("accent-soft", "accent-faint"):
        assert _contrast(colours["accent-text"], colours[bg]) >= 4.5, bg
    assert _contrast(colours["on-accent"], colours["accent"]) >= 4.5
    assert _contrast(colours["on-accent"], colours["accent-hover"]) >= 4.5
    # Each module keeps its menu colour, and its text colour is one of those checked above.
    groups = dict(re.findall(r"\.g-([a-z]+) \{ --g: var\(--([a-z0-9-]+)\)", css))
    assert set(groups) == {"neutral", "blue", "gray", "amber", "red", "green"}
    assert set(groups.values()) <= {"text-2", "blue", "gray", "amber", "red", "green"}
