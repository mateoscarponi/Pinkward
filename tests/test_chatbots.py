"""The chatbots of the organization's own pages: seeing them, and what a person says of each."""

import copy

import pytest
import yaml
from django.core.exceptions import ValidationError
from django.urls import reverse

from knowledge import chat_widgets
from knowledge.schema import SchemaError
from orgs.models import Membership
from pages import chatbots
from pages.markup import Page
from pages.models import Chatbot
from tests.test_pages import Site, add, html, read, setup  # noqa: F401
from vendors.models import Vendor

pytestmark = pytest.mark.django_db

TIDIO = '<script src="//code.tidio.co/abc123.js" async></script>'
INTERCOM = "<script>(function(){s.src='https:\\/\\/widget.intercom.io\\/widget\\/x';})()</script>"


def found(body):
    return chatbots.found_in([Page(html(body), "https://www.example.com/")])


def test_widgets_are_recognised_by_their_script_or_the_code_that_loads_it():
    assert found(TIDIO) == {"Tidio"}
    assert found(INTERCOM) == {"Intercom"}


@pytest.mark.parametrize(
    "body",
    [
        "<p>We compared code.tidio.co/ and widget.intercom.io/ for you.</p>",
        '<a href="https://widget.intercom.io/">Intercom</a>',
        '<script src="https://static.zdassets.com/other/file.js"></script>',
        '<script src="https://a.test/code.tidio.co/x.js"></script>',
        '<script src="https://cdn.example.org/widgets/chat.js"></script>',  # training only
        "<script src=",
        "",
    ],
)
def test_other_things_are_not_a_chatbot(body):
    assert found(body) == set()


def test_a_reading_lists_them_once_and_notices_when_they_go(setup):  # noqa: F811
    user, org, _ = setup
    home, about = add(org, user), add(org, user, "www.example.com/about")
    site = Site(**{"/": html(TIDIO), "/about": html(TIDIO)})
    read(org, site)
    chatbot = Chatbot.objects.get()
    assert chatbot.name == "Tidio"
    assert set(chatbot.pages.all()) == {home, about}
    # Only our own pages were asked for: nobody wrote to the chatbot or to its maker.
    assert {host for host, *_ in site.asked} == {"www.example.com"}
    read(org, Site(**{"/": 500, "/about": html()}))
    assert list(chatbot.pages.all()) == [home]  # what was not read is not gone


def test_a_reading_with_a_visit_unanswered_takes_nothing_off(setup):  # noqa: F811
    user, org, _ = setup
    page = add(org, user)
    read(org, Site(**{"/": html(TIDIO)}))
    read(org, Site(**{"/": {"visitor": html(), "like": 500}}))
    assert page.chatbots.exists()


def test_the_list_the_questions_and_the_vendor(client, setup, member):  # noqa: F811
    user, org, _ = setup
    _, other, _ = member()
    theirs = Vendor.objects.create(organization=other, name="Not ours")
    ours = Vendor.objects.create(organization=org, name="Chat company")
    client.force_login(user)
    listing = reverse("pages:chatbots", args=[org.slug])
    assert "has been read yet" in client.get(listing).content.decode()
    client.post(reverse("pages:chatbot_add", args=[org.slug]), {"name": "<b>Shop</b> chat"})
    chatbot = Chatbot.objects.get()
    page = reverse("pages:chatbot", args=[org.slug, chatbot.pk])
    assert "Not checked" in client.get(listing).content.decode()
    assert "add it to the vendor access register" in client.get(page).content.decode()
    client.post(page, {"owner": "", "reads": "yes"})
    chatbot.refresh_from_db()
    assert chatbot.checked_at is None
    said = {"owner": "Web team", "reads": "yes", "acts": "no", "tells": "maybe"}
    client.post(page, {**said, "vendor": theirs.pk})
    chatbot.refresh_from_db()
    assert chatbot.vendor is None
    assert chatbot.answers == {"reads": "yes", "acts": "no"}
    client.post(page, {**said, "vendor": ours.pk})
    text = client.get(listing).content.decode()
    assert "1 to fix" in text
    assert "4 not known" in text
    assert "Chat company" in text
    assert "<b>Shop" not in text
    client.post(reverse("pages:chatbot_remove", args=[org.slug, chatbot.pk]))
    assert not Chatbot.objects.exists()


def test_one_that_is_still_in_a_page_stays(setup):  # noqa: F811
    user, org, _ = setup
    add(org, user)
    read(org, Site(**{"/": html(TIDIO)}))
    with pytest.raises(ValidationError):
        chatbots.remove(Chatbot.objects.get(), user=user)
    with pytest.raises(ValidationError):
        chatbots.add(org, name="tidio", user=user)


def test_a_viewer_reads_but_does_not_answer(client, setup, member):  # noqa: F811
    _, org, _ = setup
    chatbot = Chatbot.objects.create(organization=org, name="Shop chat")
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    assert client.get(reverse("pages:chatbots", args=[org.slug])).status_code == 200
    page = reverse("pages:chatbot", args=[org.slug, chatbot.pk])
    assert client.post(page, {"owner": "x"}).status_code == 403


def test_the_data_file_refuses_mistakes():
    data = yaml.safe_load(chat_widgets.CHAT_WIDGETS_FILE.read_text(encoding="utf-8"))
    for change in (
        {"marks": []},
        {"marks": ["no-path.test"]},
        {"marks": ["chat.example.org/"]},
        {"source": "http://a.test"},
        {"name": ""},
        {"extra": 1},
    ):
        broken = copy.deepcopy(data)
        broken["widgets"][0].update(change)
        with pytest.raises(SchemaError):
            chat_widgets.parse(broken)
