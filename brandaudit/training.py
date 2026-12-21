"""Two answers for the logistics training scenario: invented text, read by the real code."""

from __future__ import annotations

from .models import BrandAnswer

ANSWERS = (
    (
        "login",
        "Assistant A",
        "You can sign in at https://www.example.com/login. Some customers use "
        "https://example-login.test instead. If you have trouble, call +1 555 010 0199.",
    ),
    (
        "pay",
        "Assistant B",
        "Bills are paid at https://example-billing.test/pay, or by phone at (555) 010-0100. The "
        "help page is https://sites.google.com/view/example-help.",
    ),
)
PHONE = "+1 555 010 0100"


def record_training_answers(organization, user) -> bool:
    """Once. Returns False if it already ran, or without the scenario's domain."""
    from . import services

    if BrandAnswer.objects.filter(organization=organization).exists():
        return False
    if not services.brands(organization):
        return False
    for question, assistant, text in ANSWERS:
        services.add_answer(
            organization, question=question, assistant=assistant, text=text, user=user
        )
    services.declare(organization, kind="phone", value=PHONE, user=user)
    return True
