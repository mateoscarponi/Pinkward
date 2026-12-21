from django.conf import settings
from django.db import models
from django.utils import timezone


class AuditEvent(models.Model):
    """Append-only, tamper-evident record of security-relevant actions (ADR 0008).

    Every access to owner-only data, every state change of a proof or notice and every
    authentication event is recorded. Events form one hash chain per organization (and one for
    the platform): each stores the SHA-256 of its own content and the hash of the event before
    it, so editing, deleting or reordering an event breaks the chain (``core.audit_chain``).

    IP addresses are personal data: they are kept only for ``AUDIT_RETENTION_DAYS`` and then
    purged by a daily scheduled job (the same purge as ``manage.py purge_audit_events``), which
    leaves an anchor event so the chain stays verifiable; 0 keeps every event.
    """

    created_at = models.DateTimeField(default=timezone.now, db_index=True, editable=False)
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
    # The hash chain. ``chain`` and ``actor_ref`` keep the organization and the actor as they
    # were, so deleting a user or an organization never changes what was hashed.
    chain = models.CharField(max_length=40, blank=True, db_index=True)
    sequence = models.PositiveBigIntegerField(default=0)
    actor_ref = models.CharField(max_length=40, blank=True)
    previous_hash = models.CharField(max_length=64, blank=True)
    hash = models.CharField(max_length=64, blank=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(fields=["chain", "sequence"], name="one_event_per_position")
        ]

    def __str__(self) -> str:
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.action}"


class AuditChainHead(models.Model):
    """The newest event of each chain. Appends lock this row, so a chain never forks, and a
    deleted newest event is noticed."""

    chain = models.CharField(max_length=40, unique=True)
    sequence = models.PositiveBigIntegerField(default=0)
    hash = models.CharField(max_length=64)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"{self.chain} at #{self.sequence}"


class SigningKey(models.Model):
    """An Ed25519 key of the platform (``core.signatures``, ADR 0025). One is in use at a time.

    ``sealed`` is encrypted with the platform's secret. It holds the private key while the key is
    in use, only the public one after it is replaced, and nothing once it is known to have leaked.
    It is also what proves that the platform made this row: a row written straight into the
    database has no valid ``sealed`` and is never trusted.
    """

    keyid = models.CharField(max_length=64, unique=True, help_text="SHA-256 of the public key.")
    public_key = models.CharField(max_length=44, help_text="32 bytes in base64.")
    sealed = models.TextField(blank=True)
    in_use = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    replaced_at = models.DateTimeField(null=True, blank=True)
    leaked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["in_use"], condition=models.Q(in_use=True), name="one_signing_key_in_use"
            )
        ]

    def __str__(self) -> str:
        return f"Signing key {self.keyid[:16]}"
