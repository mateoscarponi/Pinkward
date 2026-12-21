"""How people outside tell the organization about a problem, and the record of what they told.

Everything here is written by the organization. Nothing a report says is opened, run or fetched,
and the assistant never reads it: whoever writes a report chooses its words.
"""

from __future__ import annotations

from datetime import date, timedelta

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from inventory.models import Asset
from orgs.models import Organization
from remediation.models import Finding


class ReportingPolicy(models.Model):
    """What the organization promises to people who report a problem."""

    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="reporting_policy"
    )
    contact = models.CharField(
        max_length=200,
        help_text="An address several people read, such as security@your-domain, or the https "
        "address of a form.",
    )
    answer_days = models.PositiveSmallIntegerField(
        default=3,
        validators=[MinValueValidator(1), MaxValueValidator(7)],
        help_text="Working days to answer that you received it. Promise only what you can keep.",
    )
    policy_url = models.URLField(blank=True)
    may_test = models.BooleanField(
        default=False,
        help_text="I can speak for the organization, and it will not take legal action against "
        "people who follow this policy in good faith.",
    )
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return self.contact


class ResearchReport(models.Model):
    """A problem somebody outside reported, as a person here wrote it down."""

    class State(models.TextChoices):
        NEW = "new", "Not answered yet"
        ANSWERED = "answered", "Answered, being checked"
        CONFIRMED = "confirmed", "Real: being fixed"
        FIXED = "fixed", "Fixed"
        NOT_CONFIRMED = "not_confirmed", "Could not be confirmed"
        NOT_OURS = "not_ours", "Not about our systems"

    OPEN = (State.NEW, State.ANSWERED, State.CONFIRMED)

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="research_reports"
    )
    received_on = models.DateField(default=timezone.localdate)
    summary = models.CharField(max_length=200, help_text="What they say is wrong, in one line.")
    details = models.TextField(
        blank=True, max_length=5000, help_text="The steps they gave. Never open what they attach."
    )
    reporter = models.CharField(
        max_length=200, blank=True, help_text="Name or address, only if they gave it."
    )
    asset = models.ForeignKey(
        Asset, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    finding = models.ForeignKey(
        Finding, null=True, blank=True, on_delete=models.SET_NULL, related_name="research_reports"
    )
    state = models.CharField(max_length=16, choices=State.choices, default=State.NEW)
    answered_on = models.DateField(null=True, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-received_on", "-pk"]

    def __str__(self) -> str:
        return self.summary

    @property
    def is_open(self) -> bool:
        return self.state in self.OPEN

    def answer_by(self, working_days: int) -> date:
        day = self.received_on
        while working_days:
            day += timedelta(days=1)
            working_days -= day.weekday() < 5
        return day
