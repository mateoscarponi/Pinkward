"""Posture follows the scope lock, runs on a schedule, and never holds a transaction open while it
waits on the network."""

import pytest
from django.conf import settings
from django.db import connection
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory.models import Asset
from orgs.models import Membership
from posture import services
from posture.models import CheckResult
from posture.tasks import run_scheduled_checks
from scopes.models import Scope
from tests.test_inventory_import import verified_scope
from tests.test_posture import GOOD_HEADERS, lookup_from, page, tls


def _sources(during=None):
    def lookup(name, rdtype):
        if during:
            during()
        return lookup_from({})(name, rdtype)

    return {"lookup": lookup, "fetch": lambda h, p: page(**GOOD_HEADERS), "probe": tls()}


def _domain_org(member, value="example.com"):
    user, org, _ = member(role=Membership.Role.ANALYST)
    scope = verified_scope(org, value, kind=Scope.Kind.DOMAIN)
    now = timezone.now()
    Asset.objects.create(
        organization=org,
        scope=scope,
        kind=Asset.Kind.DOMAIN,
        identifier=value,
        first_seen=now,
        last_seen=now,
    )
    return user, org, scope


@pytest.mark.django_db
def test_a_lapsed_scope_stops_showing_and_scoring_its_results(client, member):
    user, org, scope = _domain_org(member)
    services.run(org, user=user, **_sources())
    assert services.score(org) is not None
    assert CheckResult.objects.filter(organization=org).exists()

    Scope.objects.filter(pk=scope.pk).update(verified_until=timezone.now())

    assert services.score(org) is None
    assert not services.visible_results(org).exists()
    client.force_login(user)
    body = client.get(reverse("posture:overview", args=[org.slug])).content.decode()
    assert "There is no SPF record" not in body
    assert CheckResult.objects.filter(organization=org).exists()  # history is kept


@pytest.mark.django_db
def test_checks_run_daily_for_every_organization_and_one_failure_stops_none(member, monkeypatch):
    entry = next(
        e
        for e in settings.CELERY_BEAT_SCHEDULE.values()
        if e["task"] == "posture.run_scheduled_checks"
    )
    assert entry["schedule"] == 24 * 60 * 60

    _, first, _ = _domain_org(member, "example.com")
    _, second, _ = _domain_org(member, "example.org")
    calls = []
    real_run = services.run

    def flaky(organization, **sources):
        calls.append(organization.pk)
        if organization == first:
            raise RuntimeError("resolver down")
        return real_run(organization, **_sources())

    monkeypatch.setattr(services, "run", flaky)
    assert run_scheduled_checks() == {"organizations": 1, "failed": 1}
    assert sorted(calls) == sorted([first.pk, second.pk])
    event = AuditEvent.objects.get(action="posture.run", organization=second)
    assert event.actor is None


@pytest.mark.django_db(transaction=True)
def test_network_checks_run_outside_any_transaction(member, monkeypatch):
    # Real commits here: verifying the domain would start a real discovery on commit.
    from inventory.tasks import discover_scope

    monkeypatch.setattr(discover_scope, "delay", lambda *args, **kwargs: None)
    user, org, _ = _domain_org(member)
    seen = []
    services.run(org, user=user, **_sources(during=lambda: seen.append(connection.in_atomic_block)))
    assert seen
    assert not any(seen)
    assert CheckResult.objects.filter(organization=org).exists()
