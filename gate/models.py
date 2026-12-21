"""What no other program should touch, whatever the signed rules allow (ADR 0030)."""

from __future__ import annotations

from django.conf import settings
from django.db import models

from orgs.models import Organization


class NeverTouch(models.Model):
    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="never_touch"
    )
    # Networks and names, each in its one normal spelling.
    entries = models.JSONField(default=list, blank=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"Never touch, {self.organization}"
