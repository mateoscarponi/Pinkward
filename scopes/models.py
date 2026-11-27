from __future__ import annotations

import ipaddress
import secrets

from django.conf import settings
from django.db import models
from django.utils import timezone

from orgs.models import Organization


class ScopeQuerySet(models.QuerySet):
    def active(self):
        return self.filter(verified_until__gt=timezone.now())


class Scope(models.Model):
    """A network or domain an organization claims to control.

    A scope only unlocks data while it has a valid ownership proof (``verified_until`` in the
    future). Expired scopes keep their history but stop collection and display.
    """

    class Kind(models.TextChoices):
        CIDR = "cidr", "Network (CIDR)"
        DOMAIN = "domain", "Domain"

    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="scopes")
    kind = models.CharField(max_length=8, choices=Kind.choices)
    value = models.CharField(max_length=255, help_text="Normalised network or domain.")
    label = models.CharField(max_length=120, blank=True)
    verified_until = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    objects = ScopeQuerySet.as_manager()

    class Meta:
        ordering = ["kind", "value"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "kind", "value"], name="unique_scope_per_org"
            )
        ]

    def __str__(self) -> str:
        return self.value

    @property
    def is_active(self) -> bool:
        return self.verified_until is not None and self.verified_until > timezone.now()

    def network(self):
        return ipaddress.ip_network(self.value) if self.kind == self.Kind.CIDR else None

    def contains_ip(self, ip: str) -> bool:
        if self.kind != self.Kind.CIDR:
            return False
        try:
            return ipaddress.ip_address(ip) in self.network()
        except ValueError:
            return False

    def contains_hostname(self, hostname: str) -> bool:
        if self.kind != self.Kind.DOMAIN or not hostname:
            return False
        host = hostname.strip().lower().rstrip(".")
        return host == self.value or host.endswith("." + self.value)

    def refresh_verification(self, save: bool = True) -> None:
        """Recompute ``verified_until`` from the proofs that are currently valid."""
        now = timezone.now()
        latest = (
            self.proofs.filter(status=OwnershipProof.Status.VERIFIED, valid_until__gt=now)
            .order_by("-valid_until")
            .values_list("valid_until", flat=True)
            .first()
        )
        self.verified_until = latest
        if save:
            self.save(update_fields=["verified_until"])


def _new_token() -> str:
    return secrets.token_urlsafe(32)


def _new_challenge_id() -> str:
    return secrets.token_hex(8)


class OwnershipProof(models.Model):
    class Method(models.TextChoices):
        DNS_TXT = "dns_txt", "DNS TXT record"
        HTTPS_FILE = "https_file", "HTTPS file"
        REVERSE_DNS_TXT = "reverse_dns_txt", "Reverse DNS TXT record"
        ATTESTATION = "attestation", "Attestation by a staff member"

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        VERIFIED = "verified", "Verified"
        EXPIRED = "expired", "Expired"
        REJECTED = "rejected", "Rejected"
        REVOKED = "revoked", "Revoked"

    AUTOMATED_METHODS = frozenset({Method.DNS_TXT, Method.HTTPS_FILE, Method.REVERSE_DNS_TXT})

    scope = models.ForeignKey(Scope, on_delete=models.CASCADE, related_name="proofs")
    method = models.CharField(max_length=20, choices=Method.choices)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.PENDING)
    token = models.CharField(max_length=64, default=_new_token, editable=False)
    challenge_id = models.CharField(max_length=32, default=_new_challenge_id, editable=False)
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    attested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    request_note = models.TextField(
        blank=True, help_text="For attestations: how staff can confirm ownership."
    )
    justification = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    challenge_expires_at = models.DateTimeField()
    verified_at = models.DateTimeField(null=True, blank=True)
    valid_until = models.DateTimeField(null=True, blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    attempts = models.PositiveIntegerField(default=0)
    last_error = models.CharField(max_length=255, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.get_method_display()} for {self.scope} ({self.status})"

    @property
    def is_automated(self) -> bool:
        return self.method in self.AUTOMATED_METHODS
