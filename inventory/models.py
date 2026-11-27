from django.conf import settings
from django.db import models

from orgs.models import Organization
from scopes.models import Scope


class ImportBatch(models.Model):
    """One import of exposure data, with counters that show what the scope lock discarded."""

    class Source(models.TextChoices):
        SHADOWSERVER = "shadowserver", "Shadowserver report (CSV)"
        INVENTORY = "inventory", "Own inventory (CSV)"
        SHODAN = "shodan", "Shodan (verified scopes only)"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="import_batches"
    )
    source = models.CharField(max_length=16, choices=Source.choices)
    filename = models.CharField(max_length=255, blank=True)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    is_complete_snapshot = models.BooleanField(
        default=False,
        help_text="The file lists every exposed service the source saw in the verified scopes.",
    )
    rows_total = models.PositiveIntegerField(default=0)
    rows_accepted = models.PositiveIntegerField(default=0)
    rows_out_of_scope = models.PositiveIntegerField(default=0)
    rows_invalid = models.PositiveIntegerField(default=0)
    rows_unclassified = models.PositiveIntegerField(default=0)
    assets_new = models.PositiveIntegerField(default=0)
    findings_opened = models.PositiveIntegerField(default=0)
    findings_reopened = models.PositiveIntegerField(default=0)
    findings_resolved = models.PositiveIntegerField(default=0)
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.get_source_display()} import {self.created_at:%Y-%m-%d %H:%M}"


class Asset(models.Model):
    """An exposed service (address, port, transport) inside a verified scope."""

    class Transport(models.TextChoices):
        TCP = "tcp", "TCP"
        UDP = "udp", "UDP"

    class Criticality(models.TextChoices):
        UNKNOWN = "unknown", "Not set"
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"
        SAFETY = "safety", "Safety-critical"

    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="assets")
    scope = models.ForeignKey(
        Scope, null=True, blank=True, on_delete=models.SET_NULL, related_name="assets"
    )
    ip = models.GenericIPAddressField()
    port = models.PositiveIntegerField()
    transport = models.CharField(max_length=3, choices=Transport.choices, default=Transport.TCP)
    hostname = models.CharField(max_length=253, blank=True)
    country = models.CharField(max_length=2, blank=True)
    protocol = models.CharField(max_length=80, blank=True)
    vendor = models.CharField(max_length=120, blank=True)
    product = models.CharField(max_length=120, blank=True)
    version = models.CharField(max_length=80, blank=True)
    fingerprint_id = models.CharField(max_length=64, blank=True)
    confidence = models.PositiveSmallIntegerField(default=0)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    last_source = models.CharField(max_length=16, blank=True)
    is_decoy = models.BooleanField(default=False)
    criticality = models.CharField(
        max_length=8, choices=Criticality.choices, default=Criticality.UNKNOWN
    )
    exposure_control = models.TextField(
        blank=True,
        help_text="Compensating control that restricts who can reach the service "
        "(for example a source-address allowlist). Recorded by an administrator.",
    )

    class Meta:
        ordering = ["ip", "port"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "ip", "port", "transport"], name="unique_asset_per_org"
            )
        ]

    def __str__(self) -> str:
        return f"{self.ip}:{self.port}/{self.transport}"

    @property
    def endpoint(self) -> str:
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        return f"{host}:{self.port}/{self.transport}"


class Observation(models.Model):
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name="observations")
    batch = models.ForeignKey(ImportBatch, on_delete=models.CASCADE, related_name="observations")
    observed_at = models.DateTimeField()
    source = models.CharField(max_length=16)
    protocol = models.CharField(max_length=80, blank=True)
    vendor = models.CharField(max_length=120, blank=True)
    product = models.CharField(max_length=120, blank=True)
    version = models.CharField(max_length=80, blank=True)
    hostname = models.CharField(max_length=253, blank=True)
    # At most 256 printable characters; always rendered escaped (it is attacker-controlled).
    banner_excerpt = models.CharField(max_length=256, blank=True)
    cves = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-observed_at"]

    def __str__(self) -> str:
        return f"{self.asset} at {self.observed_at:%Y-%m-%d}"
