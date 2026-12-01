from django.conf import settings
from django.db import models

from orgs.models import Organization


class DecoyEvent(models.Model):
    """One interaction with a decoy the organization operates inside its own network.

    Only the fields needed to alert and to share indicators are kept; payloads are never
    stored. Events are purged after ``DECOY_EVENT_RETENTION_DAYS``.
    """

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="decoy_events"
    )
    sensor = models.CharField(max_length=80, blank=True)
    occurred_at = models.DateTimeField(db_index=True)
    src_ip = models.GenericIPAddressField()
    src_port = models.PositiveIntegerField(null=True, blank=True)
    dst_port = models.PositiveIntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=40, blank=True)
    event_type = models.CharField(max_length=40, blank=True)
    imported_at = models.DateTimeField(auto_now_add=True)
    imported_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["-occurred_at"]

    def __str__(self) -> str:
        return f"{self.src_ip} -> {self.protocol or 'decoy'} at {self.occurred_at:%Y-%m-%d %H:%M}"


class SearchEngineLookup(models.Model):
    """What a search engine said about one address, for one organization (ADR 0009).

    Only the services inside the organization's verified scopes are kept: answers about shared
    addresses also describe other people's sites, and those are never stored. It is the cache
    of that address until ``expires_at``.
    """

    class Status(models.TextChoices):
        FOUND = "found", "Services found"
        EMPTY = "empty", "Nothing seen"
        ERROR = "error", "Could not ask"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="search_engine_lookups"
    )
    connector = models.CharField(max_length=16)
    address = models.GenericIPAddressField()
    reason = models.CharField(max_length=200, blank=True)
    status = models.CharField(max_length=5, choices=Status.choices)
    services = models.PositiveIntegerField(default=0)
    fetched_at = models.DateTimeField()
    expires_at = models.DateTimeField()

    class Meta:
        ordering = ["-fetched_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "connector", "address"], name="one_lookup_per_address"
            )
        ]

    def __str__(self) -> str:
        return f"{self.connector} on {self.address} at {self.fetched_at:%Y-%m-%d}"


class SearchEngineRun(models.Model):
    """One pass of a search-engine connector over an organization's verified scopes."""

    class Trigger(models.TextChoices):
        SCHEDULE = "schedule", "Daily schedule"
        MANUAL = "manual", "Started by a person"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="search_engine_runs"
    )
    connector = models.CharField(max_length=16)
    trigger = models.CharField(max_length=8, choices=Trigger.choices)
    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    targets = models.PositiveIntegerField(default=0)
    lookups = models.PositiveIntegerField(default=0)
    cached = models.PositiveIntegerField(default=0)
    services_found = models.PositiveIntegerField(default=0)
    accepted = models.PositiveIntegerField(default=0)
    not_in_inventory = models.PositiveIntegerField(default=0)
    batch = models.ForeignKey(
        "inventory.ImportBatch", null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started_at", "-pk"]

    def __str__(self) -> str:
        return f"{self.connector} for {self.organization} at {self.started_at:%Y-%m-%d %H:%M}"
