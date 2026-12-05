import secrets

from django.conf import settings
from django.db import models

from orgs.models import Organization
from remediation.models import Finding


def _new_reference() -> str:
    return "EXP-" + secrets.token_hex(4).upper()


class Notice(models.Model):
    """A message to the owner of exposed systems, or a request to take down a domain that imitates
    the organization (ADR 0010), sent only after a second person approves it."""

    class Kind(models.TextChoices):
        EXPOSURE = "exposure", "Exposure notice"
        TAKEDOWN = "takedown", "Takedown request"

    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        PENDING = "pending", "Waiting for approval"
        APPROVED = "approved", "Approved"
        SENT = "sent", "Sent"
        ACKNOWLEDGED = "acknowledged", "Acknowledged"
        CLOSED = "closed", "Closed"

    class Outcome(models.TextChoices):
        NONE = "", "—"
        REMEDIATED = "remediated", "Remediated"
        EXPIRED = "expired", "No response"
        CANCELLED = "cancelled", "Cancelled"

    class ContactSource(models.TextChoices):
        SECURITY_TXT = "security_txt", "security.txt (RFC 9116)"
        RDAP_ABUSE = "rdap_abuse", "RDAP abuse contact (RFC 9083)"
        RFC2142 = "rfc2142", "Role mailbox (RFC 2142), unverified"
        MANUAL = "manual", "Entered manually"

    class Tlp(models.TextChoices):
        CLEAR = "TLP:CLEAR", "TLP:CLEAR"
        GREEN = "TLP:GREEN", "TLP:GREEN"
        AMBER = "TLP:AMBER", "TLP:AMBER"
        AMBER_STRICT = "TLP:AMBER+STRICT", "TLP:AMBER+STRICT"
        RED = "TLP:RED", "TLP:RED"

    OPEN_STATUSES = (Status.SENT, Status.ACKNOWLEDGED)

    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="notices")
    reference = models.CharField(max_length=16, unique=True, default=_new_reference, editable=False)
    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.EXPOSURE)
    findings = models.ManyToManyField(Finding, related_name="notices")
    recipient_email = models.EmailField()
    contact_source = models.CharField(max_length=16, choices=ContactSource.choices)
    contact_detail = models.CharField(max_length=255, blank=True)
    tlp = models.CharField(max_length=20, choices=Tlp.choices, default=Tlp.AMBER_STRICT)
    note = models.TextField(blank=True, max_length=1000)
    subject = models.CharField(max_length=200, blank=True)
    body = models.TextField(blank=True)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.DRAFT)
    outcome = models.CharField(max_length=12, choices=Outcome.choices, blank=True, default="")
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    submitted_at = models.DateTimeField(null=True, blank=True)
    approved_at = models.DateTimeField(null=True, blank=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    closed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.reference} to {self.recipient_email} ({self.status})"
