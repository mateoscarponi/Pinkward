"""The second step at sign-in (ADR 0023): codes, recovery codes, who must have one, and every way
around it that we could think of."""

import io
import re
import time
from datetime import timedelta

import pytest
from allauth.mfa.models import Authenticator
from allauth.mfa.totp.internal.auth import format_hotp_value, hotp_value
from django.core.management import CommandError, call_command
from django.test import Client, override_settings
from django.urls import reverse
from django.utils import timezone

from accounts import crypto, second_step
from consulting.models import Consultant
from core.models import AuditEvent
from orgs.models import Membership
from tests.conftest import PASSWORD
from tests.test_consulting import grant, make_consultant
from tests.test_local_mode import local

# Real transactions: what happens after a change is saved is part of what is tested.
pytestmark = pytest.mark.django_db(transaction=True)

ACTIVATE = "mfa_activate_totp"
SIGN_IN = "mfa_authenticate"
# Of the current half minute, the one before and the one after: each code works once, so a test
# that needs several takes them in turn.
NOW, NEXT, BEFORE = 0, 1, -1


def code(secret: str, step: int = NOW) -> str:
    return format_hotp_value(hotp_value(secret, int(time.time()) // 30 + step))


@pytest.fixture(autouse=True)
def _steady_clock(monkeypatch):
    """A code never expires in the middle of a test."""
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now)


def password_step(client, user, next_url="", password=PASSWORD):
    return client.post(
        reverse("login"), {"username": user.username, "password": password, "next": next_url}
    )


def confirm(client, password=PASSWORD):
    """What a sensitive page asks for before it opens, from someone with only a password."""
    return client.post(reverse("account_reauthenticate"), {"password": password})


def set_up_app(client) -> tuple[str, list[str]]:
    """Set up an authenticator app as a person does. Returns its key and the recovery codes."""
    confirm(client)
    secret = client.get(reverse(ACTIVATE)).context["form"].secret
    response = client.post(reverse(ACTIVATE), {"code": code(secret, BEFORE)}, follow=True)
    assert response.status_code == 200
    return secret, response.context["unused_codes"]


@pytest.fixture
def person(make_user, member):
    """Someone with an authenticator app, signed out."""
    user = make_user(username="keeper")
    _, user.org, _ = member(user=user, name="Harbour Works")
    client = Client()
    password_step(client, user)
    user.secret, user.codes = set_up_app(client)
    return user


def signed_in(client) -> bool:
    return client.get(reverse("orgs:list")).status_code == 200


def actions(prefix="auth.") -> list[str]:
    events = AuditEvent.objects.filter(action__startswith=prefix).order_by("pk")
    return list(events.values_list("action", flat=True))


# --- Signing in ---------------------------------------------------------------------------------


def test_a_password_alone_still_works_for_whoever_has_no_second_step(client, make_user):
    response = password_step(client, make_user())
    assert response["Location"] == reverse("orgs:list")
    assert signed_in(client)


def test_a_code_is_asked_for_after_the_password_and_opens_the_page_wanted(client, person):
    wanted = reverse("orgs:dashboard", args=[person.org.slug])
    response = password_step(client, person, wanted)
    assert response["Location"] == reverse(SIGN_IN)
    assert "auth.login" not in actions()[-1:]
    response = client.post(reverse(SIGN_IN), {"code": code(person.secret)})
    assert response["Location"] == wanted
    assert client.get(wanted).status_code == 200


def test_no_page_opens_between_the_password_and_the_code(client, person):
    for page in (
        reverse("orgs:list"),
        reverse("orgs:dashboard", args=[person.org.slug]),
        reverse("mfa_index"),
        reverse(ACTIVATE),
        reverse("mfa_deactivate_totp"),
        reverse("mfa_view_recovery_codes"),
        reverse("mfa_generate_recovery_codes"),
        reverse("account_reauthenticate"),
        reverse("admin:index"),
    ):
        password_step(client, person)
        for response in (client.get(page), client.post(page)):
            if response.status_code == 405:
                continue
            assert response.status_code == 302, page
            assert "login/" in response["Location"], page
        assert "_auth_user_id" not in client.session


def test_the_code_page_does_nothing_without_the_password_first(client, person):
    response = client.post(reverse(SIGN_IN), {"code": code(person.secret)})
    assert response["Location"] == reverse("login")
    assert not signed_in(client)


def test_the_admin_site_has_no_way_in_of_its_own(client, person):
    person.is_staff = person.is_superuser = True
    person.save()
    page = reverse("admin:login")
    response = client.post(page, {"username": person.username, "password": PASSWORD})
    assert response.status_code == 302
    assert response["Location"].startswith(reverse("login"))
    assert not signed_in(client)


def test_a_code_works_once(client, person):
    password_step(client, person)
    used = code(person.secret)
    assert client.post(reverse(SIGN_IN), {"code": used}).status_code == 302
    for same in (used, f" {used} ", f"{used[:3]} {used[3:]}"):
        other = Client()
        password_step(other, person)
        assert other.post(reverse(SIGN_IN), {"code": same}).status_code == 200
        assert not signed_in(other)


def test_the_code_that_set_it_up_is_used_up_too(client, person):
    password_step(client, person)
    client.post(reverse(SIGN_IN), {"code": code(person.secret, BEFORE)})
    assert not signed_in(client)


def test_a_recovery_code_works_once_and_is_written_down(client, person):
    assert len(person.codes) == 10
    password_step(client, person)
    client.post(reverse(SIGN_IN), {"code": person.codes[3]})
    assert signed_in(client)
    event = AuditEvent.objects.get(action="auth.recovery_code_used")
    assert event.actor == person
    assert event.details == {"left": 9}
    other = Client()
    password_step(other, person)
    assert other.post(reverse(SIGN_IN), {"code": person.codes[3]}).status_code == 200
    assert not signed_in(other)


def test_another_persons_code_does_not_work(client, person, make_user):
    victim = make_user(username="victim")
    theirs = Client()
    password_step(theirs, victim)
    set_up_app(theirs)
    password_step(client, victim)
    for wrong in (code(person.secret), person.codes[0], "", "000000", "é" * 6):
        assert client.post(reverse(SIGN_IN), {"code": wrong}).status_code == 200
    assert not signed_in(client)


def test_a_second_password_does_not_borrow_the_first_ones_code(client, person, make_user):
    """The code belongs to whoever gave the password last, not to whoever began."""
    victim = make_user(username="victim")
    theirs = Client()
    password_step(theirs, victim)
    set_up_app(theirs)
    password_step(client, person)
    client.post(reverse(SIGN_IN), {"code": code(person.secret)})
    client.post(reverse("logout"))
    password_step(client, victim)
    assert not signed_in(client)
    assert reverse("login") in client.get(reverse("orgs:list"))["Location"]


def test_guessing_codes_is_cut_off_and_written_down(client, person):
    password_step(client, person)
    for _ in range(5):
        client.post(reverse(SIGN_IN), {"code": "000000"})
    # Even the right one, from any browser, until the wait is over.
    for browser in (client, Client()):
        password_step(browser, person)
        browser.post(reverse(SIGN_IN), {"code": code(person.secret)})
        assert not signed_in(browser)
    failed = AuditEvent.objects.filter(action="auth.second_step_failed")
    assert failed.count() == 5
    assert {(event.actor, event.target_id) for event in failed} == {(None, str(person.pk))}


@pytest.mark.parametrize(
    "elsewhere", ["https://evil.example/", "//evil.example/", "/\\evil.example", "javascript:1"]
)
def test_signing_in_never_leads_to_another_site(client, person, elsewhere):
    password_step(client, person, elsewhere)
    page = f"{reverse(SIGN_IN)}?next={elsewhere}"
    response = client.post(page, {"code": code(person.secret), "next": elsewhere})
    assert response["Location"] == reverse("orgs:list")
    page = f"{reverse('mfa_reauthenticate')}?next={elsewhere}"
    response = client.post(page, {"code": code(person.secret, NEXT), "next": elsewhere})
    assert response.status_code == 302
    assert "evil" not in response["Location"]


def test_a_session_that_skipped_the_second_step_is_closed(client, person):
    """Whatever opened it: here, the framework's own way to sign somebody in."""
    client.force_login(person)
    response = client.get(reverse("orgs:list"))
    assert reverse("login") in response["Location"]
    assert "_auth_user_id" not in client.session
    assert "auth.second_step_missing" in actions()


# --- Setting it up and removing it --------------------------------------------------------------


def test_setting_it_up_closes_the_sessions_that_never_gave_it(client, make_user):
    user = make_user()
    old = Client()
    password_step(old, user)
    password_step(client, user)
    assert signed_in(old)
    set_up_app(client)
    assert signed_in(client)
    assert not signed_in(old)


def test_setup_needs_the_password_again_and_a_right_code(client, make_user):
    user = make_user()
    password_step(client, user)
    response = client.get(reverse(ACTIVATE))
    assert response["Location"].startswith(reverse("account_reauthenticate"))
    assert confirm(client, "not the password").status_code == 200
    assert client.get(reverse(ACTIVATE)).status_code == 302
    confirm(client)
    assert client.get(reverse(ACTIVATE)).status_code == 200
    assert client.post(reverse(ACTIVATE), {"code": "000000"}).status_code == 200
    assert not second_step.has_second_step(user)


def test_the_confirmation_wears_off(client, make_user, monkeypatch):
    password_step(client, make_user())
    confirm(client)
    assert client.get(reverse(ACTIVATE)).status_code == 200
    later = time.time() + 301
    monkeypatch.setattr(time, "time", lambda: later)
    assert client.get(reverse(ACTIVATE)).status_code == 302


def test_removing_it_needs_the_second_step_not_only_the_password(client, person):
    password_step(client, person)
    client.post(reverse(SIGN_IN), {"code": code(person.secret)})
    remove = reverse("mfa_deactivate_totp")
    assert reverse("mfa_reauthenticate") in client.post(remove)["Location"]
    # The password page sends them to the code page, even when the password is right.
    assert reverse("mfa_reauthenticate") in confirm(client)["Location"]
    client.post(remove)
    assert second_step.has_second_step(person)
    client.post(reverse("mfa_reauthenticate"), {"code": code(person.secret, NEXT)})
    client.post(remove)
    assert not Authenticator.objects.filter(user=person).exists()  # nor recovery codes
    removed = AuditEvent.objects.filter(action="auth.second_step_removed", actor=person)
    assert {event.details["type"] for event in removed} == {"totp", "recovery_codes"}


def test_recovery_codes_are_shown_once_and_new_ones_replace_them(client, person):
    password_step(client, person)
    client.post(reverse(SIGN_IN), {"code": code(person.secret)})
    client.post(reverse("mfa_reauthenticate"), {"code": code(person.secret, NEXT)})
    page = client.get(reverse("mfa_view_recovery_codes"))
    assert not any(value.encode() in page.content for value in person.codes)
    download = client.get(reverse("mfa_download_recovery_codes"))
    assert not any(value.encode() in download.content for value in person.codes)
    page = client.post(reverse("mfa_generate_recovery_codes"), follow=True)
    assert not set(page.context["unused_codes"]) & set(person.codes)
    assert "no-store" in page["Cache-Control"]
    other = Client()
    password_step(other, person)
    other.post(reverse(SIGN_IN), {"code": person.codes[0]})
    assert not signed_in(other)


def test_every_change_is_written_down_without_secrets(person):
    assert "auth.second_step_added" in actions()
    assert "auth.recovery_codes_created" in actions()
    details = str(list(AuditEvent.objects.values_list("details", flat=True)))
    assert person.secret not in details
    assert not any(value in details for value in person.codes)


def test_secrets_are_encrypted_and_survive_a_change_of_key(client, person, settings):
    stored = str(list(Authenticator.objects.values_list("data", flat=True)))
    assert person.secret not in stored
    old = settings.SECRET_KEY
    settings.SECRET_KEY = "another-key-" + "y" * 50
    settings.SECRET_KEY_FALLBACKS = [old]
    password_step(client, person)
    client.post(reverse(SIGN_IN), {"code": code(person.secret)})
    assert signed_in(client)
    settings.SECRET_KEY_FALLBACKS = []  # used once: closed again with the new key
    app = Authenticator.objects.get(user=person, type="totp")
    assert crypto.decrypt(app.data["secret"]) == person.secret


def test_a_lost_key_lets_nobody_in_and_says_so(client, person, settings):
    settings.SECRET_KEY = "another-key-" + "y" * 50
    password_step(client, person)
    response = client.post(reverse(SIGN_IN), {"code": code(person.secret)})
    assert b"can no longer check your codes" in response.content
    assert not signed_in(client)


# --- An organization that asks for it -----------------------------------------------------------


def ask(client, org, days="14"):
    page = reverse("signin:overview", args=[org.slug])
    return client.post(page, {"action": "ask", "days": days})


@pytest.fixture
def admin(client, person):
    """``person``, an administrator with a second step, signed in and just confirmed."""
    password_step(client, person)
    client.post(reverse(SIGN_IN), {"code": code(person.secret)})
    client.post(reverse("mfa_reauthenticate"), {"code": code(person.secret, NEXT)})
    return person


def test_people_have_days_to_get_ready_and_then_set_it_up_to_go_on(client, admin, member):
    late, org, _ = member(role=Membership.Role.VIEWER, org=admin.org)
    home = reverse("orgs:dashboard", args=[org.slug])
    ask(client, org)
    org.refresh_from_db()
    assert org.second_step_due == timezone.localdate() + timedelta(days=14)
    event = AuditEvent.objects.get(action="auth.second_step_required")
    assert (event.actor, event.organization) == (admin, org)

    theirs = Client()
    password_step(theirs, late)
    page = theirs.get(home)
    assert b"you have none yet" in page.content
    org.second_step_due = timezone.localdate()
    org.save()
    assert theirs.get(home)["Location"] == reverse("mfa_index")
    listed = theirs.get(reverse("orgs:list"))
    assert b"Needs a second step" in listed.content
    assert b"open finding" not in listed.content
    set_up_app(theirs)  # not locked out: this is all it takes
    assert theirs.get(home).status_code == 200


def test_the_rule_covers_every_page_and_only_that_organization(make_user, member, admin):
    late, org, _ = member(role=Membership.Role.ANALYST, org=admin.org)
    _, other, _ = member(user=late, name="Quayside Freight")
    org.second_step_due = timezone.localdate()
    org.save()
    client = Client()
    password_step(client, late)
    for name in ("reports:json", "remediation:list", "inventory:assets", "signin:overview"):
        assert client.get(reverse(name, args=[org.slug]))["Location"] == reverse("mfa_index")
        assert client.get(reverse(name, args=[other.slug])).status_code == 200


def test_the_rule_covers_consultants(make_user, admin):
    advisor = make_consultant(make_user)
    grant(admin.org, advisor, by=admin)
    client = Client()
    password_step(client, advisor)
    assert admin.org.name.encode() in client.get(reverse("portfolio")).content
    admin.org.second_step_due = timezone.localdate()
    admin.org.save()
    home = reverse("orgs:dashboard", args=[admin.org.slug])
    assert client.get(home)["Location"] == reverse("mfa_index")
    assert client.get(reverse("portfolio")).context["rows"] == []
    assert Consultant.objects.get(user=advisor).is_active


def test_only_an_administrator_changes_the_rule_after_confirming(client, person, member):
    org = person.org
    page = reverse("signin:overview", args=[org.slug])
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    outsider, _, _ = member(name="Quayside Freight")
    for user, expected in ((analyst, 403), (outsider, 404)):
        theirs = Client()
        password_step(theirs, user)
        confirm(theirs)
        assert ask(theirs, org).status_code == expected
    assert b"Who is ready" not in Client().get(page).content
    password_step(client, person)
    client.post(reverse(SIGN_IN), {"code": code(person.secret)})
    assert reverse("mfa_reauthenticate") in ask(client, org)["Location"]
    org.refresh_from_db()
    assert org.second_step_due is None


def test_turning_the_rule_off_is_confirmed_and_written_down(client, admin, monkeypatch):
    org = admin.org
    ask(client, org)
    page = reverse("signin:overview", args=[org.slug])
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 301)
    client.post(page, {"action": "stop"})
    org.refresh_from_db()
    assert org.second_step_due is not None
    monkeypatch.setattr(time, "time", lambda: now)
    client.post(page, {"action": "stop"})
    org.refresh_from_db()
    assert org.second_step_due is None
    assert AuditEvent.objects.filter(action="auth.second_step_optional", organization=org).exists()


def test_an_administrator_sets_up_theirs_first_and_picks_a_known_grace(client, admin, member):
    ask(client, admin.org, days="0")
    ask(client, admin.org, days="soon")
    second, org, _ = member(org=admin.org)
    theirs = Client()
    password_step(theirs, second)
    confirm(theirs)
    assert ask(theirs, org).status_code == 302
    org.refresh_from_db()
    assert org.second_step_due is None


def test_administrators_see_who_is_ready(client, admin, member):
    late, org, _ = member(role=Membership.Role.VIEWER, org=admin.org)
    page = client.get(reverse("signin:overview", args=[org.slug]))
    assert {(p["name"], p["ready"]) for p in page.context["people"]} == {
        (admin.username, True),
        (late.username, False),
    }
    theirs = Client()
    password_step(theirs, late)
    page = theirs.get(reverse("signin:overview", args=[org.slug]))
    assert admin.username.encode() not in page.content


# --- Help from the operator ---------------------------------------------------------------------


def test_the_operator_resets_a_second_step_and_ends_the_sessions(client, admin):
    out = io.StringIO()
    call_command("reset_second_step", admin.username, stdout=out)
    assert "removed (recovery_codes, totp)" in out.getvalue()
    assert not signed_in(client)
    event = AuditEvent.objects.get(action="auth.second_step_reset")
    assert event.target_id == str(admin.pk)
    assert event.details["sessions_ended"] >= 1
    password_step(client, admin)
    assert signed_in(client)
    with pytest.raises(CommandError):
        call_command("reset_second_step", "nobody")


# --- Local mode ---------------------------------------------------------------------------------


@local
def test_local_mode_never_asks_for_a_second_step(client, make_org):
    org = make_org(name="Harbour Works", second_step_due=timezone.localdate())
    assert client.get(reverse("orgs:dashboard", args=[org.slug])).status_code == 200
    page = client.get(reverse("signin:overview", args=[org.slug]))
    assert b"does nothing here" in page.content
    assert b"My sign-in" not in page.content
    assert ask(client, org).status_code == 302
    assert client.get(reverse("mfa_index")).status_code == 404
    assert client.get(reverse(ACTIVATE)).status_code == 404


def test_the_pages_have_no_inline_code_and_the_square_is_an_image(client, make_user):
    password_step(client, make_user())
    confirm(client)
    page = client.get(reverse(ACTIVATE)).content.decode()
    assert 'src="data:image/svg+xml;base64,' in page
    assert not re.search(r"<style|style=|onclick=", page)


@override_settings(PLATFORM_NAME="Harbour Watch")
def test_the_app_shows_the_platform_and_the_username(client, make_user):
    password_step(client, make_user(username="keeper", email="keeper@example.com"))
    confirm(client)
    address = client.get(reverse(ACTIVATE)).context["totp_url"]
    assert address.startswith("otpauth://totp/keeper?")
    assert "issuer=Harbour%20Watch" in address
