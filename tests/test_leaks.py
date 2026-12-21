"""Leaked passwords: the public list, the counts people bring and what is never kept."""

import json
from datetime import timedelta

import pytest
import requests
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from leaks import services, tasks
from leaks.models import Breach, BreachList, DomainCheck, LeakedLogins
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db


def item(name, **changes):
    return {
        "Name": name,
        "Title": f"{name} title",
        "Domain": f"{name}.example",
        "BreachDate": "2024-01-02",
        "AddedDate": "2024-02-03T05:34:42Z",
        "DataClasses": ["Email addresses", "Passwords"],
        **changes,
    }


def the_list(*items):
    return lambda url: json.dumps(items).encode()


@pytest.fixture
def org(member, client):
    user, org, _ = member()
    client.force_login(user)
    verified_scope(org, "example.com", kind="domain")
    services.sync(
        fetch=the_list(
            item("Shop"), item("Stealer", IsStealerLog=True), item("Forum", DataClasses=["Names"])
        )
    )
    return org


def url(name, org, *args):
    return reverse(f"leaks:{name}", args=[org.slug, *args])


def test_the_list_is_read_whole_and_survives_a_bad_answer(org, settings):
    assert Breach.objects.count() == 3
    assert Breach.objects.get(pk="Stealer").from_infected_computers
    assert not Breach.objects.get(pk="Forum").has_passwords
    services.sync(fetch=the_list(item("Shop", Title="New title"), item("Stealer"), item("Forum")))
    assert Breach.objects.get(pk="Shop").title == "New title"

    def broken(url):
        raise requests.ConnectionError("no network")

    for fetch, reason in (
        (broken, "no network"),
        (lambda url: b"<html>", "JSON"),
        (the_list(item("Shop")), "shrank"),
        (the_list({"Name": "Shop"}, {}, {}), "KeyError"),
    ):
        known = services.sync(fetch=fetch)
        assert reason in known.error
        assert known.read_at
        assert Breach.objects.count() == 3
    settings.BREACH_LIST_URL = ""
    assert tasks.refresh_breaches() == "off"


def test_invented_and_withdrawn_breaches_are_left_out():
    services.sync(
        fetch=the_list(
            item("Real"),
            item("Fake", IsFabricated=True),
            item("Gone", IsRetired=True),
            item("Spam", IsSpamList=True),
        )
    )
    assert list(Breach.objects.values_list("name", flat=True)) == ["Real"]


def test_addresses_are_counted_and_forgotten(org, client):
    answer = {"maria.secret": ["Shop", "Stealer"], "juan.secret": ["Shop"]}
    data = {"domain": "example.com", "text": json.dumps(answer)}
    page = client.post(url("write_down", org), data, follow=True).content.decode()
    counts = dict(LeakedLogins.objects.values_list("breach_id", "addresses"))
    assert counts == {"Shop": 2, "Stealer": 1}
    assert "secret" not in page
    event = AuditEvent.objects.get(action="leaks.domain_checked")
    assert "secret" not in json.dumps(event.data if hasattr(event, "data") else str(vars(event)))
    assert "Clean or replace that computer first" in page
    assert "Have I Been Pwned</a>, under" in page


@pytest.mark.parametrize(
    "text",
    [
        "maria.secret@example.com",
        "maria.secret@example.com: 2",
        '{"maria.secret": "Shop"}',
        '{"maria.secret": ["Unknown"]}',
        '{"maria.secret"',
        "Shop: 9999999",
        "x" * 200_001,
    ],
)
def test_what_cannot_be_read_is_refused_without_repeating_it(org, text):
    with pytest.raises(ValidationError) as caught:
        services.read(text)
    assert "secret" not in str(caught.value)


def test_lines_accept_the_name_or_the_title(org):
    assert services.read("Shop: 3\n\nforum TITLE = 1\nStealer\t2\nShop: 1") == {
        "Shop": 4,
        "Forum": 1,
        "Stealer": 2,
    }
    assert services.read(" \n") == {}


def test_a_new_look_keeps_what_was_dealt_with_unless_it_grew(org, client):
    def look(text):
        client.post(url("write_down", org), {"domain": "example.com", "text": text})

    look("Shop: 3\nForum: 1")
    shop = LeakedLogins.objects.get(breach_id="Shop")
    client.post(url("handled", org, shop.pk))
    look("Shop: 3")
    shop.refresh_from_db()
    assert shop.handled_on
    assert LeakedLogins.objects.count() == 1
    look("Shop: 4")
    shop.refresh_from_db()
    assert shop.handled_on is None
    look("")
    page = client.get(url("overview", org)).content.decode()
    assert "No address of yours" in page
    client.post(url("handled", org, shop.pk))  # gone: 404 and nothing breaks


def test_the_page_says_when_to_look_again_and_when_it_is_your_own_site(org, client):
    services.write_down(org, domain="example.com", text="", user=None)
    DomainCheck.objects.update(checked_on=timezone.localdate() - timedelta(days=9))
    today = timezone.localdate().isoformat()
    services.sync(
        fetch=the_list(
            item("Shop"),
            item("Stealer"),
            item("Forum"),
            item("Yours", Domain="example.com", AddedDate=f"{today}T00:00:00Z"),
        )
    )
    page = client.get(url("overview", org)).content.decode()
    assert "New in the public list: 1 breach published" in page
    assert "Your own site is in the public list" in page


def test_only_domains_proven_today(org):
    with pytest.raises(ValidationError):
        services.write_down(org, domain="other.example", text="", user=None)
    org.scopes.update(verified_until=timezone.now() - timedelta(days=1))
    with pytest.raises(ValidationError):
        services.write_down(org, domain="example.com", text="", user=None)
    assert not DomainCheck.objects.exists()


def test_the_list_failing_is_said(org, client):
    BreachList.objects.update(error="ConnectionError")
    assert "The last try failed." in client.get(url("overview", org)).content.decode()
