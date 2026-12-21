"""The history of each fix: the second test a month later, and the honest figures."""

from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from metrics.compute import _time_to_fix, organization_summary
from remediation import history, services
from remediation.models import Finding, Fix
from tests.test_validation import (  # noqa: F401
    FakeSocket,
    _finding,
    _service,
    network,
    org_setup,
    sign,
)
from validation import engine
from validation.models import Level

pytestmark = pytest.mark.django_db
PLACE = ("192.0.2.10", 6379)


def open_redis():
    return FakeSocket(b"+PONG\r\n")


@pytest.fixture
def fixed(org_setup, network):  # noqa: F811
    """A Redis whose fix a retest proved 31 days ago."""
    admin, org, scope, _ = org_setup
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    finding = _finding(org, _service(org, scope, *PLACE))
    network[0][PLACE] = lambda: FakeSocket(b"-NOAUTH Authentication required\r\n")
    engine.retest(finding, user=admin)
    fix = finding.fixes.get()
    assert fix.proven
    assert fix.recheck_due_at == finding.resolved_at + timedelta(days=30)
    then = timezone.now() - timedelta(days=31)
    Fix.objects.update(fixed_at=then, recheck_due_at=then + timedelta(days=30))
    Finding.objects.update(resolved_at=then, verified_fixed_at=then, first_seen=then)
    finding.refresh_from_db()
    return admin, finding, network[0]


def test_a_fix_that_holds_keeps_its_date(fixed, client):
    admin, finding, _ = fixed
    before = finding.verified_fixed_at
    assert history.run_due_rechecks() == {"rechecked": 1, "came_back": 0}
    finding.refresh_from_db()
    assert finding.verified_fixed_at == finding.resolved_at == before
    assert finding.fixes.get().rechecked_at
    assert history.run_due_rechecks()["rechecked"] == 0  # only once
    client.force_login(admin)
    page = client.get(reverse("remediation:detail", args=[finding.organization.slug, finding.pk]))
    assert "and still fixed" in page.content.decode()


def test_a_problem_that_returns_opens_again_and_its_second_fix_is_another_row(fixed):
    admin, finding, places = fixed
    places[PLACE] = open_redis
    assert history.run_due_rechecks()["came_back"] == 1
    finding.refresh_from_db()
    assert (finding.status, finding.reopened_count) == ("open", 1)
    assert finding.fixes.get().came_back_at
    del places[PLACE]
    places[PLACE] = lambda: FakeSocket(b"-NOAUTH Authentication required\r\n")
    engine.retest(finding, user=admin)
    first, second = finding.fixes.all()
    assert first.came_back_at
    assert second.came_back_at is None


def test_silence_is_tried_again_and_never_counts_as_fixed(fixed):
    _, finding, places = fixed

    def silent():
        raise TimeoutError

    places[PLACE] = silent
    now = timezone.now()
    history.run_due_rechecks(now)
    fix = finding.fixes.get()
    assert (fix.rechecked_at, fix.recheck_due_at) == (None, now + timedelta(days=1))
    history.run_due_rechecks(now + timedelta(days=8))
    fix.refresh_from_db()
    assert (fix.rechecked_at, fix.recheck_due_at) == (None, None)
    finding.refresh_from_db()
    assert finding.status == "resolved"


def test_no_test_without_the_right_to_test(fixed):
    _, finding, places = fixed
    asked = []
    places[PLACE] = lambda: asked.append(1) or open_redis()
    finding.asset.scope.testing_policy.__class__.objects.update(signed_at=None, signed_by=None)
    history.run_due_rechecks()
    finding.asset.scope.__class__.objects.update(verified_until=timezone.now())
    history.run_due_rechecks(timezone.now() + timedelta(days=2))
    assert asked == []
    assert finding.fixes.get().rechecked_at is None


def test_reopening_by_hand_closes_the_fix(fixed):
    admin, finding, _ = fixed
    services.reopen(finding, user=admin)
    fix = finding.fixes.get()
    assert fix.came_back_at
    assert fix.recheck_due_at is None


def test_the_share_that_came_back(fixed):
    _, finding, _ = fixed
    org, now = finding.organization, timezone.now()
    assert organization_summary(org)["durability"]["judged"] == 0  # only 31 days old
    Fix.objects.update(fixed_at=now - timedelta(days=100), came_back_at=now - timedelta(days=40))
    assert organization_summary(org)["durability"] == {
        "judged": 1,
        "came_back": 1,
        "tested_again": 0,
    }
    Fix.objects.update(came_back_at=now - timedelta(days=1))  # 99 days later: outside the window
    assert organization_summary(org)["durability"]["came_back"] == 0


def test_the_curve_counts_the_open_ones():
    """Five problems: fixed on days 2 and 10, open for 5 and 40, accepted on day 20."""
    now = timezone.now()

    def seen(pk, days):
        return Finding(pk=pk, first_seen=now - timedelta(days=days))

    findings = [seen(1, 60), seen(2, 60), seen(3, 5), seen(4, 40), seen(5, 60)]
    fixed_on = {pk: now - timedelta(days=60 - day) for pk, day in ((1, 2), (2, 10))}
    accepted = {5: now - timedelta(days=40)}
    curve = _time_to_fix(findings, fixed_on, accepted, now)
    # By day 2: 4/5 open. By day 10: 4/5 x 2/3 open, because one is no longer watched.
    assert curve["fixed_by"] == {"7": 0.2, "30": round(1 - 4 / 5 * 2 / 3, 3), "90": None}
    assert curve["half_fixed_in_days"] is None
    assert _time_to_fix([], {}, {}, now)["fixed_by"]["7"] is None
