"""Receipts of fixed problems: small signed files an organization can hand to others (ADR 0025)."""

from __future__ import annotations

import uuid

from django.conf import settings
from django.db import models

from orgs.models import Organization
from remediation.models import Finding, Fix


class Receipt(models.Model):
    """One file, kept exactly as it was handed out.

    What it says is only ever read from ``envelope``, after its signature is checked. Whether the
    fix still holds is not in the file: it is read from ``fix`` each time the page is opened.
    """

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="fix_receipts"
    )
    finding = models.ForeignKey(
        Finding, null=True, blank=True, on_delete=models.SET_NULL, related_name="receipts"
    )
    fix = models.ForeignKey(Fix, null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    reference = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    envelope = models.TextField()
    shows_system = models.BooleanField(default=False)
    made_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    made_at = models.DateTimeField()

    class Meta:
        ordering = ["-made_at", "-pk"]

    def __str__(self) -> str:
        return f"Receipt {self.reference}"
