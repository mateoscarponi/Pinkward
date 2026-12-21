"""The training organization takes part in one program, with its name (ADR 0032).

Its line is measured from its own problems today, as if a month had just ended. The totals stay
hidden, as they would for a real program with a single organization.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from . import services
from .models import Participation, Program

NAME = "Harbor small business program (training)"
ABOUT = (
    "A made-up program for practice. A local chamber of commerce helps small companies close what "
    "they left open to the internet, with a call every month."
)
JOINED_DAYS_AGO = 75


def record_training_program(organization, user) -> bool:
    if Participation.objects.filter(organization=organization).exists():
        return False
    joined = timezone.now() - timedelta(days=JOINED_DAYS_AGO)
    program, _ = Program.objects.get_or_create(
        name=NAME,
        defaults={
            "run_by": "Harbor Chamber of Commerce (training)",
            "about": ABOUT,
            "is_training": True,
            "created_at": joined,
        },
    )
    program.staff.add(user)
    participation = services.join(
        organization,
        program,
        ends_on=timezone.localdate() + timedelta(days=180),
        show_name=True,
        by=user,
    )
    Participation.objects.filter(pk=participation.pk).update(joined_at=joined)
    services.publish(program, until=timezone.now())
    return True
