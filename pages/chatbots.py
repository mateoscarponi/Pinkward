"""The chatbots of the organization's own pages: which ones, who answers for each, and a short list
of questions that a person goes through by hand (research R50).

They are recognised in the pages that ``pages.services`` already read. The platform never writes to
a chatbot, never loads it and never asks its maker anything.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import NamedTuple

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from core.audit import record
from inventory.importers import clean_text
from knowledge.chat_widgets import widgets

from .markup import Page
from .models import Chatbot, WatchedPage

MOST_BY_HAND = 20
CHECK_AGAIN = timedelta(days=365)


class Question(NamedTuple):
    id: str
    text: str
    why: str


# In all of them, "yes" is the good answer.
QUESTIONS = (
    Question(
        "reads",
        "Do you know everything it can read?",
        "Pages, files, orders, mail. What it can read, it can repeat to anybody who asks well. "
        "Reviews and comments that strangers write can also carry orders for it.",
    ),
    Question(
        "private",
        "Does it show somebody's data only after that person proves who they are?",
        "In its settings, not in its instructions: a chatbot can be talked out of an instruction. "
        "Answer yes too if it cannot reach anybody's data.",
    ),
    Question(
        "acts",
        "Does a person approve before it refunds, books, changes or sends something?",
        "Answer yes too if it can only talk.",
    ),
    Question(
        "tells",
        "Does it say that it is a machine, and how to reach a person?",
        "What it tells a customer counts as said by you.",
    ),
    Question(
        "spends",
        "Is there a limit to what it can spend in a day?",
        "Many are paid by the message. Somebody can make it talk all night.",
    ),
    Question(
        "tricked",
        "If it is tricked or says something wrong, is it written who turns it off, and how?",
        "Try turning it off once, so that you know that it works.",
    ),
)
VALUES = ("yes", "no")


class Answer(NamedTuple):
    question: Question
    value: str  # "yes", "no" or "" for not known


def found_in(pages: list[Page], *, training: bool = False) -> set[str]:
    """The names of the widgets that a script of these pages loads, or that its code names."""
    loaded, code = [], []
    for page in pages:
        for script in page.scripts:
            if script.host:
                loaded.append(script.host + script.path)
            else:
                code.append(script.code.replace("\\/", "/"))
    return {
        widget.name
        for widget in widgets()
        if widget.training is training
        and any(
            any(address.startswith(mark) for address in loaded) or any(mark in t for t in code)
            for mark in widget.marks
        )
    }


def follow(page: WatchedPage, pages: list[Page], *, whole: bool, when: datetime) -> None:
    """Bring the chatbots of ``page`` in line with one reading of it."""
    names = found_in(pages, training=page.organization.is_training)
    for name in names:
        chatbot, _ = Chatbot.objects.get_or_create(organization=page.organization, name=name)
        chatbot.first_seen = chatbot.first_seen or when
        chatbot.last_seen = when
        chatbot.save(update_fields=["first_seen", "last_seen"])
        chatbot.pages.add(page)
    if whole:
        page.chatbots.remove(*page.chatbots.exclude(name__in=names))


@transaction.atomic
def add(organization, *, name: str, user, request=None) -> Chatbot:
    """One that the reading cannot see: made at home, or loaded by another script."""
    name = clean_text(name, 80)
    if not name:
        raise ValidationError("Write its name, such as “Chat of the web shop”.")
    if organization.chatbots.filter(name__iexact=name).exists():
        raise ValidationError(f"{name} is in the list already.")
    if organization.chatbots.filter(first_seen=None).count() >= MOST_BY_HAND:
        raise ValidationError(f"There are {MOST_BY_HAND} written by hand already.")
    chatbot = Chatbot.objects.create(organization=organization, name=name)
    _record("added", chatbot, user, request)
    return chatbot


def _record(what: str, chatbot: Chatbot, user, request) -> None:
    record(
        f"pages.chatbot_{what}",
        request=request,
        actor=user,
        organization=chatbot.organization,
        target=chatbot,
        name=chatbot.name,
    )


@transaction.atomic
def check(chatbot: Chatbot, *, owner: str, vendor, answers: dict, user, request=None) -> None:
    """Keep what a person said of it. A question without a clear answer stays not known."""
    owner = clean_text(owner, 120)
    if not owner:
        raise ValidationError("Write who answers for it: a role, such as “Web team”.")
    chatbot.owner, chatbot.vendor = owner, vendor
    chatbot.answers = {q.id: answers[q.id] for q in QUESTIONS if answers.get(q.id) in VALUES}
    chatbot.checked_by, chatbot.checked_at = user, timezone.now()
    chatbot.save()
    _record("checked", chatbot, user, request)


@transaction.atomic
def remove(chatbot: Chatbot, *, user, request=None) -> None:
    if chatbot.pages.exists():
        raise ValidationError("It is still in one of your pages, so it stays in the list.")
    _record("removed", chatbot, user, request)
    chatbot.delete()


def answers_of(chatbot: Chatbot) -> list[Answer]:
    return [Answer(question, chatbot.answers.get(question.id, "")) for question in QUESTIONS]


def overview(organization) -> list[dict]:
    limit = timezone.now() - CHECK_AGAIN
    rows = []
    for chatbot in organization.chatbots.select_related("vendor").prefetch_related("pages"):
        values = [answer.value for answer in answers_of(chatbot)]
        rows.append(
            {
                "chatbot": chatbot,
                "pages": list(chatbot.pages.all()),
                "to_fix": values.count("no"),
                "not_known": values.count(""),
                "old": bool(chatbot.checked_at and chatbot.checked_at < limit),
            }
        )
    return rows
