import secrets

from django.conf import settings
from django.db import models

from inventory.models import Asset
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


def _token() -> str:
    return secrets.token_hex(16)


class Tripwire(models.Model):
    """A fake path, file or key that the organization puts in a place of its own (ADR 0031)."""

    class Kind(models.TextChoices):
        PATH = "path", "Fake page of your web site"
        MCP = "mcp", "Fake list of tools for AI assistants"
        KEY = "key", "Fake AI key"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="tripwires"
    )
    kind = models.CharField(max_length=4, choices=Kind.choices)
    # The proven domain or host name it belongs to. Without the proof, a touch is not listened to.
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="tripwires")
    place = models.CharField(max_length=200)
    public = models.BooleanField(default=False, help_text="Anybody on the internet can reach it.")
    token = models.CharField(max_length=32, unique=True, default=_token, editable=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    placed_at = models.DateTimeField(null=True, blank=True, help_text="What came before is a test.")
    retired_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["retired_at", "-created_at"]

    def __str__(self) -> str:
        return f"{self.get_kind_display()}: {self.place}"


class TripwireTouch(models.Model):
    """One address that touched a tripwire on one day, however many times it did.

    What the visitor sent is never kept, only the name its program gave. Purged with the decoy
    events, after ``DECOY_EVENT_RETENTION_DAYS``.
    """

    tripwire = models.ForeignKey(Tripwire, on_delete=models.CASCADE, related_name="touches")
    day = models.DateField()
    source = models.CharField(max_length=39, blank=True)
    program = models.CharField(max_length=100, blank=True)
    times = models.PositiveIntegerField(default=1)
    first_at = models.DateTimeField()
    last_at = models.DateTimeField(db_index=True)
    test = models.BooleanField(default=False)

    class Meta:
        ordering = ["-last_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["tripwire", "day", "source", "test"], name="one_touch_a_day_each"
            )
        ]

    def __str__(self) -> str:
        return f"{self.source or 'somebody'} on {self.day}"
