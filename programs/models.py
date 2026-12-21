"""Programs that help many small organizations, each of which asked to take part (ADR 0032).

A CERT, a chamber of commerce, a university clinic or a consultant runs a program. The instance
operator creates it and says who runs it. An organization is in it only while one of its own
administrators wants it to be: nothing here lets a program add, look at or write to anybody.
"""

from __future__ import annotations

import re
import secrets
from datetime import date

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone

from orgs.models import Organization

# Letters and digits that nobody confuses when they read a code aloud: 31 of them, 20 per code.
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_LENGTH, PART = 20, 5


def tidy_code(value: str) -> str:
    """A code as it is stored, in groups of five, however the person typed it."""
    letters = re.sub(r"[^A-Z0-9]", "", (value or "").upper())
    return "-".join(letters[start : start + PART] for start in range(0, len(letters), PART))


def new_code() -> str:
    return tidy_code("".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH)))


class Program(models.Model):
    name = models.CharField(max_length=120, unique=True)
    run_by = models.CharField(
        max_length=120, help_text="Who runs it. Shown to each organization before it joins."
    )
    about = models.TextField(
        max_length=1000, help_text="What help it gives, in plain words. Shown before joining."
    )
    # One code for everybody, so the platform never tells the program who used it.
    code = models.CharField(max_length=32, unique=True, default=new_code, editable=False)
    staff = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        blank=True,
        related_name="programs",
        help_text="The people who see the program's page.",
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Off: every organization leaves at once, each with a line in its activity "
        "record, and the program's page closes.",
    )
    is_training = models.BooleanField(
        default=False, help_text="Takes training organizations only, so no made-up number is mixed."
    )
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


class ParticipationQuerySet(models.QuerySet):
    def open(self):
        """Not ended by anyone: it may still be past its end date until the daily check."""
        return self.filter(ended_at__isnull=True)

    def active(self, on: date | None = None):
        """What a program may count: open, within its dates, in an active program."""
        return self.open().filter(ends_on__gte=on or timezone.localdate(), program__is_active=True)


class Participation(models.Model):
    """One organization takes part in one program, until a date, by its administrator's choice."""

    class EndReason(models.TextChoices):
        LEFT = "left", "Left"
        EXPIRED = "expired", "Reached its end date"
        CLOSED = "closed", "The program closed"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="participations"
    )
    program = models.ForeignKey(Program, on_delete=models.CASCADE, related_name="participations")
    show_name = models.BooleanField(default=False)
    ends_on = models.DateField()
    joined_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+"
    )
    joined_at = models.DateTimeField(default=timezone.now)
    ended_at = models.DateTimeField(null=True, blank=True)
    end_reason = models.CharField(max_length=16, choices=EndReason.choices, blank=True)
    # The last month whose figures count this organization, and its own line of that month if it
    # chose to show its name. Both are erased when it leaves.
    counted_in = models.CharField(max_length=7, blank=True)
    own_figures = models.JSONField(default=dict, blank=True)

    objects = ParticipationQuerySet.as_manager()

    class Meta:
        ordering = ["-joined_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "program"],
                condition=Q(ended_at__isnull=True),
                name="one_open_participation",
            )
        ]

    def __str__(self) -> str:
        return f"{self.organization} in {self.program}"


class ProgramMonth(models.Model):
    """A program's totals for one month, computed once and then frozen, as the public statistics
    are: live totals would show the numbers of whoever joined or left between two looks."""

    program = models.ForeignKey(Program, on_delete=models.CASCADE, related_name="months")
    period = models.CharField(max_length=7, help_text="The month that ended, YYYY-MM.")
    as_of = models.DateTimeField()
    organizations = models.PositiveIntegerField(help_text="How many the totals count.")
    unnamed_left_out = models.BooleanField(default=False)
    totals = models.JSONField(default=dict, blank=True, help_text="Empty: too few to show.")

    class Meta:
        ordering = ["-period"]
        constraints = [
            models.UniqueConstraint(fields=["program", "period"], name="one_program_month")
        ]

    def __str__(self) -> str:
        return f"{self.program} {self.period}"
