"""A refusal is always logged, even of a value that is not an address.

The probe log's ip column only accepts addresses; PostgreSQL's inet type enforces it. Before this
test, refusing "example.com" crashed on PostgreSQL with a ValueError while writing the log, so the
refusal was neither recorded nor raised as EgressDenied. SQLite stored the text and hid the bug.
"""

import pytest

from tests.test_validation import new_run, org_setup  # noqa: F401  (fixture)
from validation.egress import EgressDenied, EgressGuard
from validation.models import Level, Probe

pytestmark = pytest.mark.django_db


def test_refusing_a_value_that_is_not_an_address_is_logged_and_raised(org_setup):  # noqa: F811
    admin, _, scope, _ = org_setup
    run = new_run(scope, admin)
    guard = EgressGuard(run, resolver=lambda host: [])

    with pytest.raises(EgressDenied, match="not an IP address"):
        guard.authorize("example.com", 22, level=Level.SAFE_ACTIVE, action="tcp")

    probe = Probe.objects.get(run=run)
    assert probe.outcome == Probe.Outcome.DENIED
    assert probe.ip is None
    assert "example.com" in probe.detail
