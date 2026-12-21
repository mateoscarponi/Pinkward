"""Single sign-on with the operator's own provider (ADR 0023), against a provider made of code."""

import base64
import hashlib
import html
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse

import jwt
import pytest
from allauth.socialaccount.models import SocialAccount, SocialApp, SocialToken
from django.contrib import admin
from django.test import Client
from django.urls import reverse

from accounts import sso
from core import netsafe
from core.models import AuditEvent
from tests.conftest import PASSWORD
from tests.test_second_step import (
    NOW,
    SIGN_IN,
    code,
    confirm,
    password_step,
    person,  # noqa: F401  (a fixture)
    signed_in,
)

pytestmark = pytest.mark.django_db(transaction=True)

ISSUER = "https://id.example.com"
CALLBACK = "/accounts/single-sign-on/callback/"


class Provider:
    """A provider that behaves. Each test changes what it needs to misbehave."""

    def __init__(self):
        self.claims = {"sub": "u-1", "email": "ana@example.com", "email_verified": True}
        self.token = {}  # what the ID token says differently
        self.discovery = {}
        self.answers = {}  # path: (status, body), instead of the good answer
        self.calls = []
        self.challenge = ""

    def __call__(self, method, host, path, *, body=None, headers=None, **kwargs):
        self.calls.append((method, host, path, kwargs))
        if path in self.answers:
            status, answer = self.answers[path]
        else:
            status, answer = 200, getattr(self, "_" + path.strip("/.").split("/")[-1][:5])(body)
        answer = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
        found = {"content-type": "application/json", "location": "https://evil.example/"}
        return netsafe.FetchResult(status, answer, False, "198.51.100.7", found)

    def _openi(self, body):
        return {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "userinfo_endpoint": f"{ISSUER}/userinfo",
            "jwks_uri": f"{ISSUER}/keys",
        } | self.discovery

    def _token(self, body):
        sent = dict(urllib.parse.parse_qsl(body.decode()))
        digest = hashlib.sha256(sent["code_verifier"].encode()).digest()
        assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == self.challenge
        assert sent["client_secret"] == "test-secret"
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": "pinkward", "iat": now, "exp": now + 300, "auth_time": now}
        claims |= {"sub": self.claims["sub"]} | self.token
        claims = {key: value for key, value in claims.items() if value is not None}
        return {"access_token": "at-1", "token_type": "Bearer", "id_token": _sign(claims)}

    def _useri(self, body):
        return self.claims


def _sign(claims):
    return jwt.encode(claims, "k" * 32, algorithm="HS256")


@pytest.fixture
def provider(settings, monkeypatch):
    settings.OIDC_ISSUER = ISSUER
    settings.OIDC_CLIENT_ID = "pinkward"
    settings.OIDC_CLIENT_SECRET = "test-secret"
    settings.OIDC_NAME = "Harbour ID"
    fake = Provider()
    monkeypatch.setattr(netsafe, "https_request", fake)
    return fake


@pytest.fixture
def ana(make_user):
    user = make_user(username="ana")
    user.email = "ana@example.com"
    user.save()
    return user


def leave(client, provider, **data):
    """Press the button. Returns what the browser is told to ask the provider."""
    page = client.post(reverse("sso_start"), data)
    assert page.status_code == 200, page
    url = html.unescape(re.search(r'content="0;url=([^"]+)"', page.content.decode()).group(1))
    assert url.startswith(f"{ISSUER}/authorize?")
    asked = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    provider.challenge = asked["code_challenge"]
    return asked


def go(client, provider, **data):
    asked = leave(client, provider, **data)
    return client.get(CALLBACK, {"code": "c-1", "state": asked["state"]})


def refused(reason):
    return AuditEvent.objects.filter(action="auth.sso_refused", details__reason=reason).exists()


def test_it_opens_the_account_with_that_verified_address_and_keeps_only_a_link(
    client, provider, ana
):
    asked = leave(client, provider, next=reverse("orgs:list"))
    assert asked["redirect_uri"] == f"http://testserver{CALLBACK}"
    assert (asked["code_challenge_method"], asked["response_type"]) == ("S256", "code")
    response = client.get(CALLBACK, {"code": "c-1", "state": asked["state"]})
    assert response["Location"] == reverse("orgs:list")
    assert client.get(reverse("mfa_index")).wsgi_request.user == ana
    link = SocialAccount.objects.get()
    assert (link.user, set(link.extra_data)) == (ana, {"auth_time"})
    assert not SocialToken.objects.exists()
    assert "at-1" not in json.dumps(dict(client.session), default=str)
    ana.refresh_from_db()
    assert ana.check_password(PASSWORD)
    actions = set(AuditEvent.objects.values_list("action", flat=True))
    assert {"auth.sso_linked", "auth.sso_login"} <= actions


def test_later_only_the_provider_and_its_id_for_the_person_count(client, provider, ana, make_user):
    go(client, provider)
    provider.claims |= {"email": "new-name@example.com", "email_verified": False}
    again = Client()
    go(again, provider)
    assert signed_in(again)

    # Someone new gets the old address at the provider: they do not inherit the account.
    provider.claims = {"sub": "u-2", "email": "ana@example.com", "email_verified": True}
    stranger = Client()
    go(stranger, provider)
    assert not signed_in(stranger)
    assert refused("already_linked")


@pytest.mark.parametrize("verified", [False, None, "false", "true", 1])
def test_an_address_the_provider_did_not_verify_links_nothing(client, provider, ana, verified):
    provider.claims["email_verified"] = verified
    go(client, provider)
    assert not signed_in(client)
    assert not SocialAccount.objects.exists()
    assert refused("email_not_verified")


def test_it_never_creates_an_account_or_picks_between_two(client, provider, ana, make_user):
    provider.claims["email"] = "nobody@example.com"
    go(client, provider)
    twin = make_user(username="twin")
    twin.email = "ANA@example.com"
    twin.save()
    provider.claims["email"] = "ana@example.com"
    go(client, provider)
    assert not signed_in(client)
    assert type(ana).objects.count() == 2
    assert not SocialAccount.objects.exists()


@pytest.mark.parametrize("change", [{"is_staff": True}, {"is_superuser": True}, {"is_active": 0}])
@pytest.mark.parametrize("linked_before", [True, False])
def test_it_never_opens_an_operators_or_a_closed_account(
    client, provider, ana, change, linked_before
):
    if linked_before:
        go(Client(), provider)
    type(ana).objects.filter(pk=ana.pk).update(**change)
    go(client, provider)
    assert not signed_in(client)


def test_the_second_step_is_still_asked_for(client, provider, person):  # noqa: F811
    person.email = "ana@example.com"
    person.save()
    assert go(client, provider)["Location"] == reverse(SIGN_IN)
    assert not signed_in(client)
    assert "at-1" not in json.dumps(dict(client.session), default=str)
    client.post(reverse(SIGN_IN), {"code": code(person.secret, NOW)})
    assert signed_in(client)


@pytest.mark.parametrize(
    "token",
    [
        {"iss": "https://other.example.com"},
        {"aud": "another-app"},
        {"exp": 1},
        {"sub": "u-9"},
        {"sub": None},
        {"iss": None},
    ],
)
def test_a_token_for_someone_or_something_else_is_refused(client, provider, ana, token):
    provider.token = token
    assert go(client, provider)["Location"] == reverse("login")
    assert not signed_in(client)
    assert refused("provider_error")


def test_a_provider_that_says_it_is_another_one_is_refused(client, provider, ana):
    provider.discovery = {"issuer": "https://other.example.com"}
    provider.token = {"iss": "https://other.example.com"}
    go(client, provider)
    assert not signed_in(client)


@pytest.mark.parametrize("path", ["/token", "/userinfo"])
@pytest.mark.parametrize(
    "answer",
    [(200, []), (200, {}), (200, b"<html>"), (500, {}), (302, {}), (200, None), (200, "x")],
)
def test_a_broken_answer_is_a_message_and_not_an_error_page(client, provider, ana, path, answer):
    provider.answers[path] = answer
    response = go(client, provider)
    assert response["Location"] == reverse("login")
    assert not signed_in(client)
    assert {call[1] for call in provider.calls} == {"id.example.com"}  # a redirect is not followed


@pytest.mark.parametrize(
    "discovery",
    [
        {"authorization_endpoint": "http://id.example.com/authorize"},
        {"authorization_endpoint": "javascript:alert(1)"},
        {"authorization_endpoint": None},
        {"token_endpoint": None},
    ],
)
def test_a_strange_address_for_the_provider_sends_nobody_there(client, provider, discovery):
    provider.discovery = discovery
    if discovery.get("token_endpoint", "") is None:
        leave(client, provider)
        return
    assert client.post(reverse("sso_start"))["Location"] == reverse("login")


def test_an_answer_nobody_asked_for_is_refused(client, provider, ana):
    asked = leave(client, provider)
    calls = len(provider.calls)
    answer = {"code": "c-1", "state": asked["state"]}
    victim = Client()  # another browser: an intruder cannot sign someone in as the intruder
    victim.get(CALLBACK, answer)
    client.get(CALLBACK, {"code": "c-1", "state": "guess"})
    client.get(CALLBACK, {"code": "c-1"})
    assert len(provider.calls) == calls
    client.get(CALLBACK, answer)
    assert signed_in(client)
    assert not signed_in(victim)
    client.post(reverse("logout"))
    client.get(CALLBACK, answer)  # and each answer works once
    assert not signed_in(client)


def test_it_never_sends_people_to_another_site_afterwards(client, provider, ana):
    for target in ("https://evil.example/", "//evil.example/", "javascript:alert(1)"):
        browser = Client()
        assert go(browser, provider, next=target)["Location"] == reverse("orgs:list")


def test_starting_needs_a_click_on_our_own_page(provider):
    strict = Client(enforce_csrf_checks=True)
    assert strict.get(reverse("sso_start")).status_code == 405
    assert strict.post(reverse("sso_start")).status_code == 403
    assert provider.calls == []


def test_starting_too_often_stops(client, provider, settings):
    settings.LOGIN_RATE_LIMIT = 2
    codes = [client.post(reverse("sso_start")).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_a_person_links_and_unlinks_their_own_account(client, provider, ana, make_user):
    provider.claims |= {"email": "other@example.com", "email_verified": False}
    password_step(client, ana)
    assert client.post(reverse("sso_start"), {"action": "link"}).status_code == 302  # confirm first
    confirm(client)
    go(client, provider, action="link")
    assert SocialAccount.objects.get().user == ana

    thief, theirs = make_user(username="thief"), Client()
    password_step(theirs, thief)
    confirm(theirs)
    go(theirs, provider, action="link")
    assert SocialAccount.objects.get().user == ana
    theirs.post(reverse("sso_unlink"))
    assert SocialAccount.objects.exists()

    client.post(reverse("sso_unlink"))
    assert not SocialAccount.objects.exists()
    assert AuditEvent.objects.filter(action="auth.sso_unlinked", actor=ana).exists()


def test_an_operator_cannot_link_theirs(client, provider, make_user):
    boss = make_user(username="boss", is_staff=True)
    password_step(client, boss)
    confirm(client)
    go(client, provider, action="link")
    assert not SocialAccount.objects.exists()


@pytest.mark.parametrize("asked_again", [True, False])
def test_someone_without_a_password_confirms_at_the_provider(client, provider, ana, asked_again):
    ana.set_unusable_password()
    ana.save()
    hour_ago = int(time.time()) - 3600
    provider.token = {"auth_time": hour_ago}
    go(client, provider)
    set_up = reverse("mfa_activate_totp")
    assert client.get(set_up)["Location"].startswith(reverse("sso_confirm"))
    page = client.get(reverse("sso_confirm"), {"next": set_up})
    assert page.context["next"] == set_up
    # Without asking them again, the provider says when they last proved who they are.
    provider.token = {} if asked_again else {"auth_time": hour_ago}
    asked = leave(client, provider, action="confirm", next=set_up)
    assert (asked["prompt"], asked["max_age"]) == ("login", "0")
    assert client.get(CALLBACK, {"code": "c-1", "state": asked["state"]})["Location"] == set_up
    assert client.get(set_up).status_code == (200 if asked_again else 302)


def test_a_fresh_sign_in_there_does_not_replace_the_password_here(client, provider, ana):
    go(client, provider)
    location = client.get(reverse("mfa_activate_totp"))["Location"]
    assert location.startswith(reverse("account_reauthenticate"))


def test_it_does_not_exist_until_it_is_set_up(client, ana):
    assert b"single-sign-on" not in client.get(reverse("login")).content
    assert client.post(reverse("sso_start")).status_code == 404
    assert client.get(CALLBACK).status_code == 404
    assert netsafe.api_hosts(sso.API_NAME) == set()


def test_the_provider_comes_only_from_the_environment(client, provider, ana):
    SocialApp.objects.create(
        provider="openid_connect", provider_id="sso", name="Planted", client_id="x"
    )
    assert leave(client, provider)["client_id"] == "pinkward"
    assert not {SocialApp, SocialToken, SocialAccount} & set(admin.site._registry)


# --- The guard for outside calls -------------------------------------------------------------


@pytest.fixture
def reached(settings, monkeypatch):
    """Which addresses the guard would connect to, with names that resolve to ``reached.at``."""
    settings.OIDC_ISSUER = ISSUER

    class Reached(list):
        at = "192.168.1.20"

    seen = Reached()

    class Pool:
        def __init__(self, host, **kwargs):
            seen.append((host, kwargs["server_hostname"], kwargs["cert_reqs"]))

        def urlopen(self, *args, **kwargs):
            raise netsafe.urllib3.exceptions.ProtocolError("stop here")

        def close(self):
            pass

    real = socket.getaddrinfo

    def look_up(host, *args, **kwargs):
        # Only the provider moves: the database may be looked up by name too.
        if host != "id.example.com":
            return real(host, *args, **kwargs)
        return [(2, 1, 6, "", (seen.at, 443))]

    monkeypatch.setattr(socket, "getaddrinfo", look_up)
    monkeypatch.setattr(netsafe.urllib3, "HTTPSConnectionPool", Pool)
    return seen


def test_a_private_address_is_refused_unless_the_operator_allows_it(client, reached, settings):
    assert client.post(reverse("sso_start"))["Location"] == reverse("login")
    assert reached == []
    settings.OIDC_PRIVATE_NETWORK = True
    client.post(reverse("sso_start"))
    assert reached == [("192.168.1.20", "id.example.com", "CERT_REQUIRED")]
    with pytest.raises(netsafe.UnsafeDestinationError):  # the others keep their rule
        netsafe.https_request("GET", "id.example.com", "/")


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "169.254.169.254", "::1", "fe80::1", "fd00:ec2::254"]
)
def test_this_computer_and_cloud_credentials_are_never_reached(client, reached, settings, address):
    settings.OIDC_PRIVATE_NETWORK = True
    reached.at = address
    client.post(reverse("sso_start"))
    assert reached == []


def test_only_hosts_the_operator_named_get_the_secret(client, provider, ana, settings):
    provider.discovery = {"token_endpoint": "https://tokens.example.net/token"}
    go(client, provider)
    assert not signed_in(client)
    assert "tokens.example.net" not in {call[1] for call in provider.calls}
    settings.OIDC_EXTRA_HOSTS = ["tokens.example.net"]
    go(client, provider)
    assert signed_in(client)


@pytest.mark.parametrize(
    "values", [{"OIDC_ISSUER": ISSUER}, {"OIDC_ISSUER": "http://id.example.com", "BOTH": "1"}]
)
def test_half_a_configuration_does_not_start(values):
    if values.pop("BOTH", None):
        values |= {"OIDC_CLIENT_ID": "x", "OIDC_CLIENT_SECRET": "x"}
    run = subprocess.run(
        [sys.executable, "-c", "import config.settings_test"],
        env=os.environ | values,
        capture_output=True,
        text=True,
    )
    assert "ImproperlyConfigured" in run.stderr
    assert "OIDC_ISSUER" in run.stderr
