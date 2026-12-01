from django.conf import settings
from django.db import models

from inventory.models import Asset
from orgs.models import Organization


class Finding(models.Model):
    """An exposed service matched to a fingerprint, with a priority and a plan."""

    class Priority(models.TextChoices):
        IMMEDIATE = "immediate", "Immediate"
        URGENT = "urgent", "Urgent"
        PLANNED = "planned", "Planned"
        MONITOR = "monitor", "Monitor"

    class Status(models.TextChoices):
        OPEN = "open", "Open"
        MITIGATED = "mitigated", "Fix reported, awaiting confirmation"
        RESOLVED = "resolved", "Resolved"
        ACCEPTED = "accepted", "Risk accepted"

    ACTIVE_STATUSES = (Status.OPEN, Status.MITIGATED)

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="findings"
    )
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="findings")
    fingerprint_id = models.CharField(max_length=64)
    title = models.CharField(max_length=200)
    priority = models.CharField(max_length=10, choices=Priority.choices, default=Priority.MONITOR)
    priority_rank = models.PositiveSmallIntegerField(default=1)
    score = models.PositiveSmallIntegerField(default=0)
    decision = models.JSONField(default=dict, blank=True)
    cves = models.JSONField(default=list, blank=True)
    epss_max = models.FloatField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.OPEN)
    status_note = models.TextField(blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    resolved_at = models.DateTimeField(null=True, blank=True)
    resolution = models.CharField(max_length=255, blank=True)
    reopened_count = models.PositiveIntegerField(default=0)
    verified_fixed_at = models.DateTimeField(
        null=True, blank=True, help_text="When a retest confirmed that the issue is gone."
    )
    verification = models.JSONField(
        default=dict, blank=True, help_text="Evidence of the latest retest."
    )
    change = models.JSONField(
        default=dict,
        blank=True,
        help_text="For a finding opened by surface monitoring: what changed, and when it was seen.",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-priority_rank", "first_seen"]
        constraints = [
            models.UniqueConstraint(fields=["asset", "fingerprint_id"], name="unique_finding")
        ]

    def __str__(self) -> str:
        return f"{self.title} on {self.asset}"

    @property
    def time_to_remediation(self):
        if self.resolved_at is None:
            return None
        return self.resolved_at - self.first_seen


class PlanStep(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="steps")
    order = models.PositiveSmallIntegerField()
    title = models.CharField(max_length=200)
    detail = models.TextField()
    done = models.BooleanField(default=False)
    done_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    done_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["order"]

    def __str__(self) -> str:
        return f"{self.order}. {self.title}"
