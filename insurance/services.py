"""The questions with what is known about each one (ADR 0027)."""

from __future__ import annotations

from django.conf import settings

from . import seen
from .models import Declaration
from .questions import DECLARED

DECLARED_STATE, NOT_CHECKED = "declared", seen.NOT_CHECKED
STATES = {seen.VERIFIED: "Verified", DECLARED_STATE: "Declared", NOT_CHECKED: "Not checked"}
ABOUT = (
    "Verified: the platform looked, at what the row says and on that day. Declared: a person said "
    "so and stands behind it; the platform did not check it. Not checked: nobody knows, or a clean "
    "look proves nothing. This is not a certificate, an insurer's decision or advice, and it has "
    "no score."
)
UNSEEN = "Nothing. This cannot be seen from outside."


def _row(question_id, text, state, answer, why, looked) -> dict:
    return {
        "id": question_id,
        "question": text,
        "state": state,
        "state_label": STATES[state],
        "answer": answer,
        "why": why,
        "looked": looked,
    }


def declared_row(question, said: Declaration | None, looked: str = UNSEEN) -> dict:
    """A person's answer. One past its date, or that says it is not known, is no answer."""
    if said is None:
        state, answer, why = NOT_CHECKED, "Not known", "Nobody has answered."
    else:
        state, answer = DECLARED_STATE, said.get_answer_display()
        why = (
            f"{said.who} said so on {said.said_on} and stands behind it, not "
            f"{settings.PLATFORM_NAME}."
        )
        if said.is_expired:
            state, answer = NOT_CHECKED, "Not known"
            why = (
                f"{said.who} said “{said.get_answer_display()}” on {said.said_on}, but the answer "
                f"expired on {said.look_again_on}. Ask again."
            )
        elif said.answer == Declaration.Answer.NOT_KNOWN:
            state, why = NOT_CHECKED, f"{said.who} said on {said.said_on} that it is not known."
    row = _row(question.id, question.text, state, answer, why, looked)
    row |= {"asked_of_people": True, "note": said.note if said else ""}
    if said:
        row |= {
            "said": said.answer,
            "said_by": said.who,
            "said_on": said.said_on.isoformat(),
            "look_again_on": said.look_again_on.isoformat(),
            "expired": said.is_expired,
        }
    return row


def rows(organization) -> list[dict]:
    """What the platform saw first, in the order an insurer's scan would raise it, then what only
    people know."""
    said = {
        d.question: d
        for d in Declaration.objects.filter(organization=organization).select_related("said_by")
    }
    look = seen.Look(organization)
    shown = [
        _row(key, text, found.state, found.answer, found.why, found.looked)
        for key, text, found in seen.answers(look)
    ]
    for question in DECLARED:
        looked = (look.ways_in() if question.id == "mfa-remote" else "") or UNSEEN
        shown.append(declared_row(question, said.get(question.id), looked))
    return shown


def report(organization) -> dict:
    """The page as data, for the evidence pack."""
    return {"about": ABOUT, "questions": rows(organization)}
