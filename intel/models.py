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
