"""The first-run tutorial: the header link and the integrity of its content."""

import importlib.util
import json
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
def test_the_header_links_to_the_tutorial_when_it_is_configured(client, member):
    user, org, _ = member()
    client.force_login(user)
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert b'href="http://localhost:8768/"' in response.content
    assert b'rel="noopener noreferrer"' in response.content


@override_settings(TUTORIAL_URL="")
def test_no_link_without_a_tutorial_address(client, member):
    user, org, _ = member()
    client.force_login(user)
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert b">Learn<" not in response.content


def test_every_inventory_item_is_taught_and_every_reference_resolves():
    module = _build_docs()
    regions = json.loads((TUTORIAL / "media" / "captures" / "manifest.json").read_text())
    assert module.problems("en") == []
    assert regions, "screenshots have a manifest of regions"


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


def test_captions_exist_for_every_recorded_video():
    course = json.loads((TUTORIAL / "content" / "en" / "course.json").read_text(encoding="utf-8"))
    for module in course["modules"]:
        video = module.get("video")
        if not video or not (TUTORIAL / "media" / "video" / f"{video}.webm").exists():
            continue
        for lang in ("en", "es"):
            assert (
                (TUTORIAL / "content" / "captions" / f"{video}.{lang}.vtt")
                .read_text(encoding="utf-8")
                .startswith("WEBVTT")
            )
