"""Breakwater finds exposed services itself, with no outside search engine (ADR 0020).

``inventory.outside.authorize`` is the rule for every address that is looked up or tested, and
nothing in the platform asks a third-party search engine or needs a key for one.
"""

from pathlib import Path

import pytest
from django.conf import settings
from django.urls import NoReverseMatch, reverse
from django.utils import timezone

from inventory.models import Asset, ImportBatch
from inventory.outside import DISCOVERY_SOURCES, OutOfScope, authorize
from orgs.models import Membership
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

ROOT = Path(__file__).resolve().parent.parent
CODE = ("*.py", "*.html", "*.yaml", "*.yml", "*.toml", "*.example", "*.js", "*.css")
SKIPPED = {".venv", ".venv-tutorial", "node_modules", ".git", "migrations", "tutorial", "docs"}


def test_an_address_inside_a_verified_network_is_authorized(member):
    _, org, _ = member(role=Membership.Role.ADMIN)
    verified_scope(org, "192.0.2.0/28")
    target = authorize(org, "192.0.2.5")
    assert target.ip == "192.0.2.5"
    assert "192.0.2.0/28" in target.reason


@pytest.mark.parametrize("value", ["198.51.100.7", "192.0.2.99", "not-an-address", ""])
def test_anything_else_is_refused(member, value):
    _, org, _ = member(role=Membership.Role.ADMIN)
    verified_scope(org, "192.0.2.0/28")
    with pytest.raises(OutOfScope):
        authorize(org, value)


def test_an_address_a_verified_domain_points_to_is_authorized(member):
    _, org, _ = member(role=Membership.Role.ADMIN)
    verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    Asset.objects.create(
        organization=org,
        kind=Asset.Kind.IP,
        identifier="203.0.113.4",
        first_seen=timezone.now(),
        last_seen=timezone.now(),
        details={"hostnames": ["www.example.com"]},
    )
    assert "www.example.com" in authorize(org, "203.0.113.4").reason
    Asset.objects.create(
        organization=org,
        kind=Asset.Kind.IP,
        identifier="203.0.113.5",
        first_seen=timezone.now(),
        last_seen=timezone.now(),
        details={"hostnames": ["www.example.org"]},
    )
    with pytest.raises(OutOfScope):
        authorize(org, "203.0.113.5")


def test_only_the_own_network_check_counts_as_an_outside_view():
    assert DISCOVERY_SOURCES == ("sweep",)
    assert "shodan" not in ImportBatch.Source.values


def test_no_search_engine_setting_page_or_schedule_is_left():
    for name in ("SHODAN_API_KEY", "SHODAN_API_URL", "SEARCH_ENGINE_MAX_LOOKUPS"):
        assert not hasattr(settings, name)
    with pytest.raises(NoReverseMatch):
        reverse("intel:search_run", args=["any"])
    tasks = {entry["task"] for entry in settings.CELERY_BEAT_SCHEDULE.values()}
    assert "intel.refresh_search_engine" not in tasks


def test_the_code_names_no_search_engine_company():
    found = []
    for pattern in CODE:
        for path in ROOT.rglob(pattern):
            if SKIPPED & set(path.relative_to(ROOT).parts) or path.name == Path(__file__).name:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
            if "shodan" in text or "censys" in text:
                found.append(str(path.relative_to(ROOT)))
    assert found == []
