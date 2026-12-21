"""Tripwires: making one, listening without giving anything away, and the problem it opens."""

import json
import re
from datetime import timedelta

import pytest
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from drills import syslog
from intel import tripwires
from intel.models import Tripwire, TripwireTouch
from intel.services import purge_old_events
from inventory.models import Asset
from orgs.models import Membership
from remediation import lifecycle
from remediation.models import Finding
from scopes.models import Scope
from tests.test_inventory_import import verified_scope
from validation import engine

pytestmark = pytest.mark.django_db

Kind = Tripwire.Kind
VISITOR = "203.0.113.9"


def name_of(org, identifier="www.example.com"):
    scope = verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    now = timezone.now()
    return Asset.objects.create(
        organization=org,
        scope=scope,
        kind=Asset.Kind.HOSTNAME,
        identifier=identifier,
        status=Asset.Status.CONFIRMED,
        first_seen=now,
        last_seen=now,
    )


@pytest.fixture
def setup(member):
    user, org, _ = member()
    return user, org, name_of(org)


def make(setup, kind=Kind.KEY, place="Accounts folder", public=False, placed=True):
    user, org, home = setup
    tripwire = tripwires.add(org, kind=kind, asset=home, place=place, public=public, user=user)
    if placed:
        tripwires.place(tripwire, user=user)
    return tripwire


def use(client, tripwire, **extra):
    return client.get(f"/t/{tripwire.token}/chat/completions", REMOTE_ADDR=VISITOR, **extra)


# --- What is copied -------------------------------------------------------------------------------


def test_what_is_copied_points_only_here_and_looks_like_no_companys_key(setup):
    address = "https://pinkward.example.org/t/abc"
    for kind, place in ((Kind.KEY, "x"), (Kind.MCP, "x"), (Kind.PATH, "/old-admin/a.zip")):
        text = "\n".join(
            part["text"]
            for part in tripwires.kit(make(setup, kind, place), address, "pinkward.example.org")
        )
        assert set(re.findall(r"https?://[^/\s\"]+", text)) == {"https://pinkward.example.org"}
        for prefix in ("sk-", "sk_", "AKIA", "ghp_", "github_pat_", "AIza", "xox", "hf_", "gsk_"):
            assert prefix not in text
        assert not re.search(r"ignore|instruction|you are|please|system", text, re.IGNORECASE)
    mcp = tripwires.kit(make(setup, Kind.MCP), address, "h")[0]["text"]
    assert json.loads(mcp)["mcpServers"]["customer-records"]["url"] == address


@pytest.mark.parametrize(
    "place",
    ["old", "/", "/a b", "/a;}", '/a"', "/a\nreturn", "/../etc", "//example.org", "/$x", ""],
)
def test_a_fake_page_cannot_break_the_configuration_it_goes_in(setup, place):
    with pytest.raises(ValidationError):
        make(setup, Kind.PATH, place)


def test_only_in_places_the_organization_proved(setup, member):
    user, _org, home = setup
    _, other, _ = member()
    with pytest.raises(ValidationError):
        tripwires.add(other, kind=Kind.KEY, asset=home, place="x", public=False, user=user)
    Scope.objects.update(verified_until=timezone.now() - timedelta(days=1))
    with pytest.raises(ValidationError):
        make(setup)


# --- Listening ------------------------------------------------------------------------------------


def test_everybody_gets_the_same_answer_and_nothing_they_send_is_kept(client, setup):
    tripwire = make(setup)
    answers = [
        client.post(
            f"/t/{token}/v1/messages?url=https://evil.test/",
            data="<script>secret-prompt</script>",
            content_type="text/plain",
            HTTP_USER_AGENT="bot\r\n<b>" + "x" * 500,
            HTTP_AUTHORIZATION="Bearer stolen",
            REMOTE_ADDR=VISITOR,
        )
        for token in (tripwire.token, "0" * 32, "not-a-token")
    ]
    assert {(a.status_code, a.content, a.headers["Content-Type"]) for a in answers} == {
        (401, b'{"error": "unauthorized"}', "application/json")
    }
    assert not any(a.cookies for a in answers)
    seen = TripwireTouch.objects.get()
    assert (seen.source, seen.times, len(seen.program)) == (VISITOR, 1, 100)
    kept = str(list(TripwireTouch.objects.values())) + str(list(Finding.objects.values()))
    for word in ("secret-prompt", "evil.test", "stolen", "\r"):
        assert word not in kept
    # The problem travels to tickets and chat: not even the address or the program are in it.
    finding = Finding.objects.get()
    assert VISITOR not in str(finding.change)
    assert "bot" not in str(finding.change)


def test_an_error_inside_does_not_change_the_answer(client, setup, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("no database")

    monkeypatch.setattr(tripwires, "touch", fail)
    assert use(client, make(setup)).status_code == 401


def test_repeated_touches_are_one_line_and_a_flood_stops(client, setup):
    tripwire = make(setup)
    for _ in range(70):
        use(client, tripwire)
    assert TripwireTouch.objects.get().times == 60  # the rest of that minute is not counted
    assert Finding.objects.count() == 1
    assert AuditEvent.objects.filter(action="tripwire.touched").count() == 1


def test_many_addresses_cannot_fill_the_table(setup, monkeypatch):
    monkeypatch.setattr(tripwires, "MOST_ADDRESSES_A_DAY", 3)
    tripwire = make(setup)
    for n in range(6):
        tripwires.touch(tripwire.token, source=f"203.0.113.{n + 1}")
    assert tripwire.touches.count() == 3


def test_before_it_is_in_place_a_touch_is_a_test(client, setup):
    tripwire = make(setup, placed=False)
    use(client, tripwire)
    assert tripwire.touches.get().test
    assert not Finding.objects.exists()


def test_public_places_are_background_and_never_a_problem(client, setup):
    for tripwire in (make(setup, Kind.PATH, "/old/a.zip"), make(setup, Kind.MCP, public=True)):
        assert tripwire.public
        use(client, tripwire)
        assert tripwire.touches.count() == 1
    assert not Finding.objects.exists()


def test_without_the_proof_or_once_retired_it_does_not_listen(client, setup):
    user, _, _ = setup
    tripwire = make(setup)
    Scope.objects.update(verified_until=timezone.now() - timedelta(days=1))
    use(client, tripwire)
    Scope.objects.update(verified_until=timezone.now() + timedelta(days=1))
    tripwires.retire(tripwire, user=user)
    use(client, tripwire)
    assert not TripwireTouch.objects.exists()


def test_the_log_receiver_takes_lines_of_allowed_web_servers_only(setup):
    tripwire = make(setup, Kind.PATH, "/old/a.zip")
    networks = syslog.allowed_sources()
    line = f"<190>Dec 20 10:00:00 web nginx: PINKWARD-DECOY {tripwire.token} {VISITOR}".encode()
    syslog.handle_message(line, "198.51.100.1", networks)
    assert not tripwire.touches.exists()
    syslog.handle_message(line, "127.0.0.1", networks)
    for bad in (b"PINKWARD-DECOY zz 1.1.1.1", line.replace(VISITOR.encode(), b"999.1.1.1")):
        syslog.handle_message(bad, "127.0.0.1", networks)
    assert tripwire.touches.get().source == VISITOR


def test_addresses_are_deleted_after_the_retention_and_zero_keeps_them(setup, settings):
    tripwire = make(setup, Kind.PATH, "/old/a.zip")
    old = timezone.now() - timedelta(days=200)
    Tripwire.objects.update(placed_at=old - timedelta(days=1))
    tripwires.touch(tripwire.token, source=VISITOR, when=old)
    tripwires.touch(tripwire.token, source=VISITOR)
    settings.DECOY_EVENT_RETENTION_DAYS = 0
    assert purge_old_events() == 0
    settings.DECOY_EVENT_RETENTION_DAYS = 180
    assert purge_old_events() == 1
    assert tripwire.touches.count() == 1


# --- The problem ----------------------------------------------------------------------------------


def test_a_person_closes_it_with_a_note_and_it_is_never_verified(client, setup):
    user, org, _ = setup
    tripwire = make(setup)
    use(client, tripwire)
    finding = Finding.objects.get()
    assert finding.fingerprint_id == f"change:tripwire-touched:{tripwire.pk}"
    assert finding.priority in ("immediate", "urgent")
    with pytest.raises(ValidationError):
        engine.retest(finding, user=user)
    lifecycle.schedule_retest(finding, now=timezone.now())
    assert finding.retest_due_at is None
    assert "tripwire's page" in finding.retest_note
    client.force_login(user)
    fixed = {"action": "report_fixed", "note": "done"}
    client.post(reverse("remediation:action", args=[org.slug, finding.pk]), fixed)
    change = reverse("intel:tripwire_change", args=[org.slug, tripwire.pk])
    client.post(change, {"action": "retire"})
    client.post(change, {"action": "close", "note": "ok"})
    finding.refresh_from_db()
    tripwire.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert tripwire.retired_at is None
    client.post(change, {"action": "close", "note": "Our new backup program opened the folder."})
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert "backup program" in finding.resolution
    assert finding.verified_fixed_at is None
    use(client, tripwire)  # again, on the same day
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.reopened_count == 1


# --- The pages ------------------------------------------------------------------------------------


def test_the_pages_from_making_one_to_its_problem(client, setup):
    user, org, home = setup
    client.force_login(user)
    listing = reverse("intel:tripwires", args=[org.slug])
    assert "No tripwire yet" in client.get(listing).content.decode()
    data = {"kind": "key", "asset": home.pk, "place": "Accounts folder"}
    page = client.post(reverse("intel:tripwire_add", args=[org.slug]), data, follow=True)
    tripwire = Tripwire.objects.get()
    text = page.content.decode()
    assert f"gateway-{tripwire.token}" in text
    assert "Not tried yet" in text
    assert "works only on this computer" in text  # the test server has no public name
    use(client, tripwire)
    detail = reverse("intel:tripwire", args=[org.slug, tripwire.pk])
    assert "The test arrived" in client.get(detail).content.decode()
    client.post(reverse("intel:tripwire_change", args=[org.slug, tripwire.pk]), {"action": "place"})
    use(client, tripwire, HTTP_USER_AGENT="<b>bold</b>")
    text = client.get(detail).content.decode()
    assert VISITOR in text
    assert "<b>bold" not in text
    assert "What you found" in text
    assert "Somebody used it" in client.get(listing).content.decode()
    finding = client.get(reverse("remediation:detail", args=[org.slug, Finding.objects.get().pk]))
    assert "Open the tripwire" in finding.content.decode()
    assert "Report as fixed" not in finding.content.decode()


def test_a_viewer_never_sees_the_address_of_a_tripwire(client, setup, member):
    _, org, _ = setup
    tripwire = make(setup)
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    page = client.get(reverse("intel:tripwire", args=[org.slug, tripwire.pk]))
    assert page.status_code == 200
    assert tripwire.token not in page.content.decode()
    change = reverse("intel:tripwire_change", args=[org.slug, tripwire.pk])
    assert client.post(change, {"action": "retire"}).status_code == 403
