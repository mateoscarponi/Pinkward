"""Passkeys as the second step at sign-in (ADR 0023), with a security key made of software."""

import hashlib
import json
import re
from pathlib import Path

import pytest
from allauth.mfa.models import Authenticator
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.test import Client
from django.urls import reverse
from fido2.cose import ES256
from fido2.utils import websafe_decode, websafe_encode
from fido2.webauthn import (
    Aaguid,
    AttestationObject,
    AttestedCredentialData,
    AuthenticatorData,
    CollectedClientData,
)

from accounts import second_step
from core.models import AuditEvent
from tests.test_second_step import SIGN_IN, confirm, password_step, signed_in

pytestmark = pytest.mark.django_db(transaction=True)

ADD = "mfa_add_webauthn"
FLAGS = AuthenticatorData.FLAG
ORIGIN = "https://testserver"


class SoftKey:
    """Answers like a security key. ``origin`` is the page the browser says it is on."""

    def __init__(self, name=b"soft-key"):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.id = hashlib.sha256(name).digest()

    def _client_data(self, kind, options, origin):
        challenge = websafe_decode(options["challenge"])
        return CollectedClientData.create(kind, challenge, origin)

    def _answer(self, response):
        key = websafe_encode(self.id)
        answer = {"id": key, "rawId": key, "type": "public-key", "response": response}
        return json.dumps(answer | {"clientExtensionResults": {}})

    def create(self, options, origin=ORIGIN):
        public = ES256.from_cryptography_key(self.private.public_key())
        data = AuthenticatorData.create(
            hashlib.sha256(options["rp"]["id"].encode()).digest(),
            FLAGS.UP | FLAGS.UV | FLAGS.AT,
            1,
            AttestedCredentialData.create(Aaguid.NONE, self.id, public),
        )
        return self._answer(
            {
                "clientDataJSON": websafe_encode(
                    self._client_data("webauthn.create", options, origin)
                ),
                "attestationObject": websafe_encode(AttestationObject.create("none", data, {})),
            }
        )

    def get(self, options, origin=ORIGIN):
        client_data = self._client_data("webauthn.get", options, origin)
        rp = hashlib.sha256(options["rpId"].encode()).digest()
        data = AuthenticatorData.create(rp, FLAGS.UP | FLAGS.UV, 2)
        signature = self.private.sign(data + client_data.hash, ec.ECDSA(hashes.SHA256()))
        return self._answer(
            {
                "clientDataJSON": websafe_encode(client_data),
                "authenticatorData": websafe_encode(data),
                "signature": websafe_encode(signature),
            }
        )


def options(page, kind):
    """The options as the page's script reads them."""
    found = re.search(r'<script id="passkey-options"[^>]*>(.*?)</script>', page.content.decode())
    return json.loads(found.group(1))[kind]["publicKey"]


def add_passkey(client, key, name="Work laptop"):
    confirm(client)
    page = client.get(reverse(ADD))
    credential = key.create(options(page, "creation_options"))
    return client.post(reverse(ADD), {"name": name, "credential": credential}, follow=True)


@pytest.fixture
def person(make_user):
    user = make_user(username="keeper")
    user.key = SoftKey()
    client = Client()
    password_step(client, user)
    user.codes = add_passkey(client, user.key).context["unused_codes"]
    return user


def test_a_passkey_is_asked_for_after_the_password(client, person):
    event = AuditEvent.objects.get(action="auth.second_step_added")
    assert (event.actor, event.details) == (person, {"type": "webauthn"})
    assert password_step(client, person)["Location"] == reverse(SIGN_IN)
    assert not signed_in(client)
    password_step(client, person)
    page = client.get(reverse(SIGN_IN))
    response = client.post(
        reverse(SIGN_IN), {"credential": person.key.get(options(page, "request_options"))}
    )
    assert response["Location"] == reverse("orgs:list")
    assert signed_in(client)


def test_a_recovery_code_replaces_a_lost_passkey_once(client, person):
    assert len(person.codes) == 10
    for browser, expected in ((client, True), (Client(), False)):
        password_step(browser, person)
        browser.post(reverse(SIGN_IN), {"code": person.codes[0]})
        assert signed_in(browser) is expected


def test_a_passkey_never_signs_in_without_the_password(client, person):
    assert client.post(reverse(SIGN_IN), {"credential": "{}"})["Location"] == reverse("login")
    assert client.get("/accounts/second-step/webauthn/login/").status_code == 404


def test_a_passkey_of_another_person_or_page_does_not_work(client, person, make_user):
    victim, theirs = make_user(username="victim"), Client()
    password_step(theirs, victim)
    add_passkey(theirs, SoftKey(b"victim"))
    for answer in (
        lambda wanted: person.key.get(wanted),
        lambda wanted: SoftKey(b"victim").get(wanted),  # its name, without its private key
        lambda wanted: "{}",
        lambda wanted: "0",
        lambda wanted: "not json",
    ):
        password_step(client, victim)
        wanted = options(client.get(reverse(SIGN_IN)), "request_options")
        client.post(reverse(SIGN_IN), {"credential": answer(wanted)})
        assert not signed_in(client)


def test_an_answer_given_to_a_fake_page_does_not_work(client, person):
    password_step(client, person)
    wanted = options(client.get(reverse(SIGN_IN)), "request_options")
    stolen = person.key.get(wanted, origin="https://testserver.evil.example")
    client.post(reverse(SIGN_IN), {"credential": stolen})
    assert not signed_in(client)


def test_an_answer_works_once(client, person):
    password_step(client, person)
    wanted = options(client.get(reverse(SIGN_IN)), "request_options")
    answer = person.key.get(wanted)
    client.post(reverse(SIGN_IN), {"credential": answer})
    assert signed_in(client)
    client.post(reverse("logout"))
    password_step(client, person)
    client.get(reverse(SIGN_IN))
    client.post(reverse(SIGN_IN), {"credential": answer})
    assert not signed_in(client)


def test_adding_one_needs_a_confirmation_and_a_good_answer(client, make_user):
    user = make_user()
    password_step(client, user)
    assert client.get(reverse(ADD)).status_code == 302
    confirm(client)
    wanted = options(client.get(reverse(ADD)), "creation_options")
    elsewhere = SoftKey().create(wanted, origin="https://evil.example")
    for bad in (elsewhere, "{}", "0", "false", ""):
        page = client.post(reverse(ADD), {"name": "x", "credential": bad})
        assert page.status_code == 200
    assert not second_step.has_second_step(user)


def test_only_its_owner_removes_or_renames_it_after_using_it(client, person, make_user):
    passkey = Authenticator.objects.get(user=person, type="webauthn")
    pages = [reverse(name, args=[passkey.pk]) for name in ("mfa_remove_webauthn",)]
    pages.append(reverse("mfa_edit_webauthn", args=[passkey.pk]))
    other = Client()
    password_step(other, make_user())
    confirm(other)
    for page in pages:
        assert other.post(page, {"name": "Mine"}).status_code == 404

    password_step(client, person)
    wanted = options(client.get(reverse(SIGN_IN)), "request_options")
    client.post(reverse(SIGN_IN), {"credential": person.key.get(wanted)})
    again = reverse("mfa_reauthenticate_webauthn")
    assert client.post(pages[0])["Location"].startswith(again)
    assert second_step.has_second_step(person)
    page = client.get(again)
    assert reverse("mfa_reauthenticate") in page.content.decode()  # a code is the other way
    client.post(again, {"credential": person.key.get(options(page, "request_options"))})
    client.post(pages[1], {"name": "<b>Old laptop</b>"})
    assert b"&lt;b&gt;Old laptop" in client.get(reverse("mfa_index")).content
    client.post(pages[0])
    assert not Authenticator.objects.filter(user=person).exists()


def test_the_script_is_the_platforms_own_and_pinned(client, make_user):
    password_step(client, make_user())
    confirm(client)
    page = client.get(reverse(ADD)).content.decode()
    scripts = re.findall(r"<script[^>]*>", page)
    assert len(scripts) == 2
    assert 'type="application/json"' in scripts[0]  # data: the browser never runs it
    assert re.search(r'src="/static/js/passkeys.*\.js" integrity="sha384-', scripts[1])
    source = Path("static/js/passkeys.js").read_text(encoding="utf-8")
    assert not re.search(r"https?://|innerHTML|eval\(", source)
