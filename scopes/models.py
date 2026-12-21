from __future__ import annotations

import ipaddress
import secrets
from datetime import timedelta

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

    def verification_alert(self) -> dict | None:
        """What needs the owner's attention about this scope's verification, if anything.

        ``lapsing``: the proof that keeps the scope verified ends soon and needs someone, either
        an attestation inside its warning window or an automated proof whose re-check failed.
        ``lapsed``: the scope was verified and no longer is, so nothing new is collected or
        tested for it. Uses prefetched proofs when the caller loaded them.
        """
        now = timezone.now()
        proofs = list(self.proofs.all())
        verified = OwnershipProof.Status.VERIFIED
        if self.is_active:
            valid = [
                p for p in proofs if p.status == verified and p.valid_until and p.valid_until > now
            ]
            current = max(valid, key=lambda p: p.valid_until, default=None)
            if current is None:
                return None
            left = current.valid_until - now
            if current.is_automated:
                window = timedelta(days=settings.OWNERSHIP_RECHECK_DAYS_BEFORE_EXPIRY)
                needs_someone = bool(current.last_error) and left <= window
            else:
                needs_someone = left <= timedelta(days=settings.OWNERSHIP_ATTESTATION_WARN_DAYS)
            if not needs_someone:
                return None
            return {"state": "lapsing", "until": current.valid_until, "proof": current}
        ended = [
            p
            for p in proofs
            if p.verified_at
            and p.valid_until
            and p.valid_until <= now
            and p.status in {OwnershipProof.Status.EXPIRED, verified}
        ]
        if not ended:
            return None
        last = max(ended, key=lambda p: p.valid_until)
        return {"state": "lapsed", "until": last.valid_until, "proof": last}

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
        REGISTRY_RDNS = "registry_rdns", "Registry record and reverse DNS"
        ATTESTATION = "attestation", "Attestation by a staff member"

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        VERIFIED = "verified", "Verified"
        EXPIRED = "expired", "Expired"
        REJECTED = "rejected", "Rejected"
        REVOKED = "revoked", "Revoked"

    AUTOMATED_METHODS = frozenset(
        {Method.DNS_TXT, Method.HTTPS_FILE, Method.REVERSE_DNS_TXT, Method.REGISTRY_RDNS}
    )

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
    # How the last good check saw it: resolvers asked and answering, and whether the zone is signed.
    evidence = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.get_method_display()} for {self.scope} ({self.status})"

    @property
    def is_automated(self) -> bool:
        return self.method in self.AUTOMATED_METHODS
