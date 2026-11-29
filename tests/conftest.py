import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache

from orgs.models import Membership, Organization

PASSWORD = "correct horse battery staple"


@pytest.fixture(autouse=True)
def _isolated_cache():
    """Rate-limit counters live in the cache; never let them leak between tests."""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def make_user(db):
    counter = {"n": 0}

    def _make(username=None, password=PASSWORD, **extra):
        counter["n"] += 1
        username = username or f"user{counter['n']}"
        return get_user_model().objects.create_user(username=username, password=password, **extra)

    return _make


@pytest.fixture
def make_org(db):
    counter = {"n": 0}

    def _make(name=None, **extra):
        counter["n"] += 1
        name = name or f"Organization {counter['n']}"
        slug = extra.pop("slug", None) or name.lower().replace(" ", "-")
        return Organization.objects.create(name=name, slug=slug, **extra)

    return _make


@pytest.fixture
def member(make_user, make_org):
    """Create a user who belongs to an organization. Returns ``(user, org, membership)``."""

    def _member(role=Membership.Role.ADMIN, user=None, org=None, **org_extra):
        user = user or make_user()
        org = org or make_org(**org_extra)
        membership = Membership.objects.create(user=user, organization=org, role=role)
        return user, org, membership

    return _member
