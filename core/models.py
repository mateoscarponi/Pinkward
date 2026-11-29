from django.conf import settings
from django.db import models


class AuditEvent(models.Model):
    """Append-only record of security-relevant actions.

    Every access to owner-only data, every state change of a proof or notice and every
    authentication event is recorded. IP addresses are personal data: they are kept only
    for ``AUDIT_RETENTION_DAYS`` and then purged by a daily scheduled job (the same purge
    as ``manage.py purge_audit_events``); 0 keeps every event.
    """

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    organization = models.ForeignKey(
        "orgs.Organization",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="audit_events",
    )
    action = models.CharField(max_length=64, db_index=True)
    target_type = models.CharField(max_length=64, blank=True)
    target_id = models.CharField(max_length=64, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    details = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.action}"
