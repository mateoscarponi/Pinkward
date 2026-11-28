"""Detection drills: benign activity that should trip the organization's own detection rules."""

from __future__ import annotations

import secrets

from django.conf import settings
from django.db import models
from django.utils import timezone

from inventory.models import Asset
from orgs.models import Organization
from validation.models import TestRun


def _token() -> str:
    return secrets.token_hex(8)


def _secret() -> str:
    return secrets.token_urlsafe(32)


class DrillSettings(models.Model):
    """Per-organization secret that signs alert confirmations sent by a SIEM or log forwarder."""

    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="drill_settings"
    )
    webhook_secret = models.CharField(max_length=64, default=_secret)
    rotated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"Drill settings for {self.organization}"


class Drill(models.Model):
    class Mode(models.TextChoices):
        NETWORK = "network", "Benign connection (needs level 1)"
        EVENT = "event", "Synthetic log event (no traffic)"

    class Status(models.TextChoices):
        LAUNCHED = "launched", "Waiting for the alert"
        DETECTED = "detected", "Detected"
        MISSED = "missed", "Missed"
        FAILED = "failed", "Could not launch"

    class Source(models.TextChoices):
        MANUAL = "manual", "Confirmed by a person"
        WEBHOOK = "webhook", "Webhook"
        SYSLOG = "syslog", "Forwarded log line"

    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="drills")
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="drills")
    fingerprint_id = models.CharField(max_length=64)
    rule_ref = models.CharField(max_length=80, help_text="Suricata SID or Sigma rule id.")
    techniques = models.JSONField(default=list)
    mode = models.CharField(max_length=8, choices=Mode.choices)
    token = models.CharField(max_length=16, unique=True, default=_token, editable=False)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.LAUNCHED)
    launched_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    launched_at = models.DateTimeField(default=timezone.now)
    detected_at = models.DateTimeField(null=True, blank=True)
    detection_source = models.CharField(max_length=8, choices=Source.choices, blank=True)
    test_run = models.ForeignKey(
        TestRun, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    note = models.CharField(max_length=255, blank=True)

    class Meta:
        ordering = ["-launched_at"]

    def __str__(self) -> str:
        return f"Drill {self.token} on {self.asset}"

    @property
    def seconds_to_detect(self) -> int | None:
        if self.detected_at is None:
            return None
        return max(0, int((self.detected_at - self.launched_at).total_seconds()))
