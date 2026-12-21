"""The questions with what is known about each one (ADR 0027)."""

from __future__ import annotations

from django.conf import settings

from .models import Declaration
from .questions import DECLARED

DECLARED_STATE, NOT_CHECKED = "declared", "not_checked"
STATES = {DECLARED_STATE: "Declared", NOT_CHECKED: "Not checked"}
UNSEEN = "Nothing. This cannot be seen from outside."


def _row(question, state, answer, why, looked, **extra) -> dict:
    return {
        "id": question.id,
        "question": question.text,
        "state": state,
        "state_label": STATES[state],
        "answer": answer,
        "why": why,
        "looked": looked,
        **extra,
    }


def declared_row(question, said: Declaration | None) -> dict:
    """A person's answer. One past its date, or that says it is not known, is no answer."""
    facts = {"note": "", "asked_of_people": True}
    if said is None:
        return _row(question, NOT_CHECKED, "Not known", "Nobody has answered.", UNSEEN, **facts)
    facts = {
        **facts,
        "said": said.answer,
        "said_by": said.who,
        "said_on": said.said_on.isoformat(),
        "look_again_on": said.look_again_on.isoformat(),
        "expired": said.is_expired,
        "note": said.note,
    }
    label = said.get_answer_display()
    if said.is_expired:
        why = (
            f"The answer expired on {said.look_again_on}. {said.who} said “{label}” on "
            f"{said.said_on}. Ask again."
        )
        return _row(question, NOT_CHECKED, "Not known", why, UNSEEN, **facts)
    if said.answer == Declaration.Answer.NOT_KNOWN:
        why = f"{said.who} said on {said.said_on} that it is not known."
        return _row(question, NOT_CHECKED, label, why, UNSEEN, **facts)
    why = (
        f"{said.who} said so on {said.said_on} and stands behind it, not {settings.PLATFORM_NAME}."
    )
    return _row(question, DECLARED_STATE, label, why, UNSEEN, **facts)


def rows(organization) -> list[dict]:
    said = {
        d.question: d
        for d in Declaration.objects.filter(organization=organization).select_related("said_by")
    }
    return [declared_row(question, said.get(question.id)) for question in DECLARED]
