"""The passes that let a program read one organization (ADR 0029)."""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils import timezone

from orgs.models import Organization


class ApiToken(models.Model):
    """A pass for one program and one organization, until a date. Only its hash is kept."""

    class Permission(models.TextChoices):
        """Everything a pass may ever allow. There is no "all"."""

        SUMMARY = "read:summary", "The score and how many problems are open"
        FINDINGS = "read:findings", "The problems, why each one matters and how to fix it"
        ASSETS = "read:assets", "The systems you have on the internet"
        CHANGES = "read:changes", "What changed lately"
        # Alone in its pass: a program that touches systems does not need the list of weak points.
        GUARD = "guard:check", "Only ask whether it may touch a system, and read nothing"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="api_tokens"
    )
    name = models.CharField(max_length=80)
    permissions = models.JSONField(default=list)
    typed_text = models.BooleanField(
        default=False, help_text="It may also read what people of the organization typed."
    )
    # Not a secret: it finds the row and names the pass in lists and in the activity record.
    prefix = models.CharField(max_length=8, unique=True)
    key_hash = models.CharField(max_length=64)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["-created_at", "-pk"]

    def __str__(self) -> str:
        return f"{self.name} ({self.prefix})"

    @property
    def is_expired(self) -> bool:
        return self.expires_at <= timezone.now()

    @property
    def permission_labels(self) -> list[str]:
        return [p.label for p in self.Permission if p.value in self.permissions]
