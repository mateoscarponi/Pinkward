"""The training organization's answers: some good, one partial, one expired, some never given."""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from .models import Declaration

# question, answer, note, days since it was said, days until it must be asked again
ANSWERS = (
    ("mfa-remote", "partly", "Everyone on the VPN. Not yet the warehouse remote desktop.", 20, 100),
    ("mfa-email", "yes", "", 20, 345),
    ("backups-offline", "yes", "A disk kept in the safe, changed every Friday.", 20, 345),
    ("backups-tested", "yes", "Brought back the orders database.", 380, -15),
    ("incident-plan", "no", "", 20, 70),
    ("edr", "not_known", "The IT provider has to confirm it.", 20, 10),
)


def record_training_declarations(organization, user=None) -> bool:
    if Declaration.objects.filter(organization=organization).exists():
        return False
    today = timezone.localdate()
    for question, answer, note, ago, left in ANSWERS:
        Declaration.objects.create(
            organization=organization,
            question=question,
            answer=answer,
            note=note,
            said_by=user,
            said_on=today - timedelta(days=ago),
            look_again_on=today + timedelta(days=left),
        )
    return True
