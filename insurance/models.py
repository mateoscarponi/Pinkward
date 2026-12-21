"""What a person declares about the organization (ADR 0027).

Kept apart from everything the platform saw or tested: nothing here reaches a framework's
controls, the score or a finding.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone

from orgs.models import Organization


class Declaration(models.Model):
    """One answer to one question of the closed list, by an administrator, until a date."""

    class Answer(models.TextChoices):
        YES = "yes", "Yes"
        PARTLY = "partly", "Partly"
        NO = "no", "No"
        NOT_KNOWN = "not_known", "Not known"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="declarations"
    )
    question = models.CharField(max_length=32, help_text="An id of questions.DECLARED.")
    answer = models.CharField(max_length=16, choices=Answer.choices)
    note = models.CharField(max_length=300, blank=True)
    said_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    said_on = models.DateField(default=timezone.localdate)
    look_again_on = models.DateField()

    class Meta:
        ordering = ["organization", "question"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "question"], name="one_declaration_per_question"
            )
        ]

    def __str__(self) -> str:
        return f"{self.question}: {self.answer}"

    @property
    def who(self) -> str:
        if self.said_by is None:
            return "Someone whose account is gone"
        return self.said_by.get_full_name() or self.said_by.username

    @property
    def is_expired(self) -> bool:
        return self.look_again_on <= timezone.localdate()
