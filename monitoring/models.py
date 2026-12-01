from django.conf import settings
from django.db import models

from inventory.models import DiscoveryRun
from orgs.models import Organization


class SurfaceSnapshot(models.Model):
    """A dated photo of an organization's surface, taken after every discovery and posture run.

    ``data`` holds what the latest run of each source saw: for every verified domain, the names,
    addresses, aliases, mail and name servers that discovery found; and the latest result of every
    posture check, with certificate expiry dates. Each photo is complete on its own, so any two
    can be compared (``monitoring.compare``).
    """

    class Source(models.TextChoices):
        DISCOVERY = "discovery", "Discovery"
        POSTURE = "posture", "Posture checks"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="surface_snapshots"
    )
    taken_at = models.DateTimeField()
    source = models.CharField(max_length=10, choices=Source.choices)
    discovery_run = models.ForeignKey(
        DiscoveryRun, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    hostnames = models.PositiveIntegerField(default=0)
    checks = models.PositiveIntegerField(default=0)
    changes = models.PositiveIntegerField(
        default=0, help_text="Changes since the photo before this one."
    )
    data = models.JSONField(default=dict)

    class Meta:
        ordering = ["-taken_at", "-pk"]
        indexes = [models.Index(fields=["organization", "taken_at"], name="snapshot_org_time")]

    def __str__(self) -> str:
        return f"{self.organization} at {self.taken_at:%Y-%m-%d %H:%M} ({self.source})"


class MonitoringRun(models.Model):
    """One monitoring pass for an organization: discovery of every verified domain, then the
    posture checks. Started by the weekly schedule or by a person."""

    class Trigger(models.TextChoices):
        SCHEDULE = "schedule", "Weekly schedule"
        MANUAL = "manual", "Started by a person"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="monitoring_runs"
    )
    trigger = models.CharField(max_length=8, choices=Trigger.choices)
    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    baseline = models.ForeignKey(
        SurfaceSnapshot, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    snapshot = models.ForeignKey(
        SurfaceSnapshot, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    domains = models.PositiveIntegerField(default=0)
    changes = models.PositiveIntegerField(default=0)
    important = models.PositiveIntegerField(default=0)
    findings_opened = models.PositiveIntegerField(default=0)
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started_at", "-pk"]

    def __str__(self) -> str:
        return f"Monitoring of {self.organization} at {self.started_at:%Y-%m-%d %H:%M}"
