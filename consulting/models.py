"""Consultants who advise several organizations, each one through a grant of its own (ADR 0019).

A consultant is an account the instance operator marks as such. It sees nothing until an
administrator of an organization grants it access: read only or read and work, for a purpose and
until a date, never as an administrator. Every grant, change and end is in that organization's
activity record.
"""

from __future__ import annotations

from datetime import date

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone

from orgs.models import Membership, Organization


def today() -> date:
    return timezone.localdate()


class Consultant(models.Model):
    """An account that may be granted access to organizations it does not belong to."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="consultant"
    )
    firm = models.CharField(
        max_length=120,
        help_text="The consultant's company, shown to the administrators who grant access.",
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Off: every grant of this consultant ends at once, in each organization's "
        "activity record.",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["firm", "user__username"]

    def __str__(self) -> str:
        return f"{self.display_name} ({self.firm})"

    @property
    def display_name(self) -> str:
        return self.user.get_full_name() or self.user.username


class GrantQuerySet(models.QuerySet):
    def open(self):
        """Not ended by anyone: it may still be past its end date until the daily check."""
        return self.filter(ended_at__isnull=True)

    def active(self, on: date | None = None):
        """Open, within its dates, for an active consultant: these give access."""
        return self.open().filter(
            ends_on__gte=on or today(),
            consultant__is_active=True,
            consultant__user__is_active=True,
        )


class Grant(models.Model):
    """One organization lets one consultant in, for a purpose and until a date."""

    class Level(models.TextChoices):
        VIEWER = Membership.Role.VIEWER, "Read only"
        ANALYST = Membership.Role.ANALYST, "Read and work"

    class EndReason(models.TextChoices):
        REVOKED = "revoked", "Taken back by an administrator"
        EXPIRED = "expired", "Reached its end date"
        CLOSED = "closed", "The consultant's account was closed"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="consultant_grants"
    )
    consultant = models.ForeignKey(Consultant, on_delete=models.CASCADE, related_name="grants")
    level = models.CharField(max_length=16, choices=Level.choices)
    purpose = models.CharField(max_length=200)
    ends_on = models.DateField()
    granted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+"
    )
    granted_at = models.DateTimeField(auto_now_add=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    ended_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    end_reason = models.CharField(max_length=16, choices=EndReason.choices, blank=True)
    end_note = models.CharField(max_length=300, blank=True)

    objects = GrantQuerySet.as_manager()

    class Meta:
        ordering = ["-granted_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "consultant"],
                condition=Q(ended_at__isnull=True),
                name="one_open_grant_per_consultant",
            ),
            # A grant never makes a consultant an administrator, whatever writes the row.
            models.CheckConstraint(
                condition=Q(level__in=["viewer", "analyst"]), name="grant_never_admin"
            ),
        ]

    def __str__(self) -> str:
        return f"{self.consultant} @ {self.organization} ({self.level} until {self.ends_on})"

    def is_active(self, on: date | None = None) -> bool:
        return (
            self.ended_at is None
            and self.ends_on >= (on or today())
            and self.consultant.is_active
            and self.consultant.user.is_active
        )

    def days_left(self, on: date | None = None) -> int:
        return (self.ends_on - (on or today())).days

    def state(self, on: date | None = None) -> str:
        if self.ended_at is not None:
            return self.end_reason or self.EndReason.REVOKED
        if not self.is_active(on):
            return self.EndReason.EXPIRED if self.ends_on < (on or today()) else "suspended"
        return "ending" if self.days_left(on) <= ENDING_SOON_DAYS else "active"


# A grant this close to its end date is flagged, to the organization and to the consultant.
ENDING_SOON_DAYS = 14
