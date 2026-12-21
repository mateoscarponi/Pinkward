"""What AI assistants say: reading pasted answers, telling ours from the rest, and watching."""

import pytest
from django.core.exceptions import ValidationError
from django.urls import reverse

from brandaudit import reading, services
from brandaudit.models import BrandAnswer, BrandClaim, BrandFact
from core.models import AuditEvent
from lookalikes.models import Lookalike
from orgs.models import Membership
from remediation.models import Finding
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db

ANSWER = """You can sign in to Acme at **https://login.acme-portal.com/signin** or at
[acme.example](https://www.acme.example/login). Pay at acme-pay.net, or write to
help@acme-support.org. Phone: +1 (516) 555-0142, open since 2019-05-01. Made with Node.js.
There is also https://sites.google.com/view/acme-login and our page on facebook.com/acme."""
DNS = {("acme-portal.com", "NS"): ["ns1.host.example"], ("acme-portal.com", "A"): ["192.0.2.7"]}


def lookup(name, rdtype):
    return DNS.get((name, rdtype), [])


@pytest.fixture
def acme(member):
    user, org, _ = member()
    verified_scope(org, "acme.example", kind=Scope.Kind.DOMAIN)
    return user, org


def add(org, user, text=ANSWER, question="login", assistant="Assistant A"):
    return services.add_answer(
        org, question=question, assistant=assistant, text=text, user=user, lookup=lookup
    )


def test_addresses_are_read_from_every_way_of_writing_them():
    assert reading.domains(ANSWER) == {
        "acme-portal.com": "login.acme-portal.com",
        "acme.example": "acme.example",
        "acme-pay.net": "acme-pay.net",
        "acme-support.org": "acme-support.org",
        "google.com": "sites.google.com",
        "facebook.com": "facebook.com",
    }
    assert reading.domains("hxxps://acme[.]test/x") == {"acme.test": "acme.test"}
    assert reading.domains("https://bank.example@evil.example/") == {"evil.example": "evil.example"}
    assert reading.domains("https://\u0430cme.com") == {"xn--cme-5cd.com": "xn--cme-5cd.com"}
    assert reading.domains("Use Node.js, e.g. version 2.0. Thanks.Bye") == {}


def test_phone_numbers_are_told_from_dates():
    assert reading.phones(ANSWER) == {"15165550142": "+1 (516) 555-0142"}
    assert reading.phones("On 2026-12-20 and 20/12/2026, order 123") == {}
    assert reading.same_phone("15165550142", "5165550142")
    assert not reading.same_phone("15165550142", "15165550143")


def test_a_long_answer_is_read_quickly():
    import time

    start = time.monotonic()
    for text in ("a-" * 10_000, "1 " * 10_000, "a." * 10_000, "a@" * 10_000):
        reading.domains(text)
        reading.phones(text)
    assert time.monotonic() - start < 3


def test_each_address_gets_a_verdict_and_the_text_is_not_kept(acme):
    user, org = acme
    add(org, user)
    verdicts = {place.value: place.verdict for place in services.places(org)}
    assert verdicts == {
        "acme-pay.net": "unregistered",
        "acme-support.org": "unregistered",
        "sites.google.com": "shared",
        "acme-portal.com": "other",
        "15165550142": "unknown",
        "facebook.com": "known",
        "acme.example": "ours",
    }
    stored = " ".join(
        str(value)
        for model in (BrandAnswer, BrandClaim, AuditEvent)
        for row in model.objects.values()
        for value in row.values()
    )
    assert "sign in" not in stored
    assert "Node" not in stored


def test_what_people_declare_counts_as_theirs(acme):
    user, org = acme
    add(org, user)
    services.declare(org, kind="domain", value="https://pay.acme-portal.com/x", user=user)
    services.declare(org, kind="phone", value="516-555-0142", user=user)
    verdicts = {place.value: place.verdict for place in services.places(org)}
    assert verdicts["acme-portal.com"] == verdicts["15165550142"] == "ours"
    for kind, value in (("domain", "github.io"), ("domain", "x"), ("phone", "12"), ("other", "x")):
        with pytest.raises(ValidationError):
            services.declare(org, kind=kind, value=value, user=user)


def test_what_repeats_is_marked(acme):
    user, org = acme
    add(org, user, "acme-pay.net")
    assert not services.places(org)[0].repeated
    add(org, user, "acme-pay.net", assistant="assistant a")  # the same question to the same one
    assert not services.places(org)[0].repeated
    add(org, user, "acme-pay.net", assistant="Assistant B")
    place = services.places(org)[0]
    assert place.repeated
    assert place.seen == 3


def test_a_wrong_address_can_be_watched_like_a_lookalike(acme):
    user, org = acme
    add(org, user)
    lookalike = services.watch(org, "acme-portal.com", user=user, lookup=lookup)
    assert lookalike.status == Lookalike.Status.ACTIVE
    assert Finding.objects.filter(organization=org, asset__identifier="acme.example").exists()
    assert services.watch(org, "acme-portal.com", user=user, lookup=lookup) == lookalike
    for name in ("acme.example", "facebook.com", "never-said.com"):
        with pytest.raises(ValidationError):
            services.watch(org, name, user=user, lookup=lookup)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"question": "free text"}, "question"),
        ({"assistant": " "}, "assistant"),
        ({"text": " "}, "Paste"),
    ],
)
def test_incomplete_answers_are_refused(acme, change, message):
    user, org = acme
    with pytest.raises(ValidationError, match=message):
        add(org, user, **change)


def test_limits(acme, member, settings):
    user, org = acme
    settings.BRAND_ANSWERS_PER_HOUR = 1
    add(org, user)
    with pytest.raises(ValidationError, match="Too many"):
        add(org, user)
    other, empty, _ = member()
    with pytest.raises(ValidationError, match="Verify a domain"):
        add(empty, other)


def test_the_page(acme, member, client, monkeypatch):
    user, org = acme
    monkeypatch.setattr(services, "_lookup", lambda organization: lookup)
    url = reverse("brandaudit:overview", args=[org.slug])
    client.force_login(user)
    assert "No answers yet" in client.get(url).content.decode()
    client.post(
        reverse("brandaudit:answer_add", args=[org.slug]),
        {"question": "login", "assistant": "Assistant A", "answer": ANSWER},
    )
    page = client.get(url).content.decode()
    assert "We found no owner for this name." in page
    assert 'href="https://login.acme-portal.com' not in page  # shown as text, never as a link
    client.post(reverse("brandaudit:fact_add", args=[org.slug]), {"kind": "phone", "value": "1"})
    client.post(
        reverse("brandaudit:fact_add", args=[org.slug]), {"kind": "phone", "value": "5165550142"}
    )
    fact = BrandFact.objects.get()
    client.post(reverse("brandaudit:fact_delete", args=[org.slug, fact.pk]))
    assert not BrandFact.objects.exists()
    response = client.post(
        reverse("brandaudit:watch", args=[org.slug]), {"domain": "acme-portal.com"}
    )
    assert "/lookalikes/" in response.url
    assert "Being watched" in client.get(url).content.decode()
    client.post(reverse("brandaudit:watch", args=[org.slug]), {"domain": "nope.com"})

    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    assert "Read the answer" not in client.get(url).content.decode()
    answer = BrandAnswer.objects.get()
    delete = reverse("brandaudit:answer_delete", args=[org.slug, answer.pk])
    assert client.post(delete).status_code == 403
    outsider, _, _ = member()
    client.force_login(outsider)
    assert client.get(url).status_code == 404
    client.force_login(user)
    client.post(delete)
    assert not BrandAnswer.objects.exists()


def test_the_training_answers_load_once(member):
    from brandaudit.training import record_training_answers

    user, org, _ = member()
    org.is_training = True
    org.save()
    assert not record_training_answers(org, user)  # no verified domain yet
    verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    assert record_training_answers(org, user)
    assert not record_training_answers(org, user)
    verdicts = {place.value: place.verdict for place in services.places(org)}
    assert verdicts["example-billing.test"] == "unregistered"
    assert verdicts["example-login.test"] == "other"
    assert verdicts["5550100100"] == "ours"
