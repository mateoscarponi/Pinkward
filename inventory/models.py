from django.conf import settings
from django.db import models
from django.utils import timezone

from orgs.models import Organization
from scopes.models import Scope


class ImportBatch(models.Model):
    """One import of exposure data, with counters that show what the scope lock discarded."""

    class Source(models.TextChoices):
        SHADOWSERVER = "shadowserver", "Shadowserver report (CSV)"
        INVENTORY = "inventory", "Own inventory (CSV)"
        ACTIVE = "active", "Owner-authorized active test"
        SWEEP = "sweep", "Check of a whole verified network"
        NMAP = "nmap", "nmap (XML)"
        NUCLEI = "nuclei", "nuclei (JSON Lines)"
        PROWLER = "prowler", "Prowler (JSON-OCSF)"
        SCUBAGEAR = "scubagear", "ScubaGear, for Microsoft 365 (JSON)"
        SCUBAGOGGLES = "scubagoggles", "ScubaGoggles, for Google Workspace (JSON)"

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
    rows_information = models.PositiveIntegerField(
        default=0, help_text="Results of a tool that are not about a problem: not kept."
    )
    assets_new = models.PositiveIntegerField(default=0)
    findings_opened = models.PositiveIntegerField(default=0)
    findings_reopened = models.PositiveIntegerField(default=0)
    findings_resolved = models.PositiveIntegerField(default=0)
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.get_source_display()} import {self.created_at:%Y-%m-%d %H:%M}"


# Sources that are cloud accounts (ADR 0014): what they report is confirmed by the account's own
# API, not by a scope, and is never tested or looked up.
CLOUD_SOURCES = frozenset({"aws", "azure", "gcp"})


class Asset(models.Model):
    """Something an organization exposes to the internet, inside a verified scope or reported by
    one of its connected cloud accounts (ADR 0014).

    Most assets are network services (address, port, transport). Other kinds describe the rest of
    an organization's attack surface: its domains and host names, addresses, certificates, mail
    domains, cloud storage and code repositories. Those use ``identifier`` instead of an address.
    """

    class Kind(models.TextChoices):
        SERVICE = "service", "Network service"
        DOMAIN = "domain", "Domain"
        HOSTNAME = "hostname", "Host name"
        IP = "ip", "IP address"
        CERTIFICATE = "certificate", "TLS certificate"
        EMAIL_DOMAIN = "email_domain", "Mail domain"
        CLOUD_STORAGE = "cloud_storage", "Cloud storage"
        CLOUD_ACCOUNT = "cloud_account", "Cloud account"
        CODE_REPOSITORY = "code_repository", "Code repository"

    class Status(models.TextChoices):
        CONFIRMED = "confirmed", "Confirmed (a verified scope or a connected cloud account)"
        CANDIDATE = "candidate", "Candidate (not verified yet)"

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
    # The connected cloud account that reports it (ADR 0014). It shows the asset like a verified
    # scope would, but allows no test, check or lookup of it.
    cloud_account = models.ForeignKey(
        "cloud.CloudAccount",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="assets",
    )
    kind = models.CharField(max_length=16, choices=Kind.choices, default=Kind.SERVICE)
    identifier = models.CharField(
        max_length=512,
        blank=True,
        help_text="Name of a non-service asset: a domain, host name, certificate fingerprint, "
        "bucket or repository URL.",
    )
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.CONFIRMED)
    discovered_via = models.CharField(
        max_length=32, blank=True, help_text="How the asset was found, for example ct or dns_mx."
    )
    details = models.JSONField(
        default=dict, blank=True, help_text="Public facts found during discovery (DNS, RDAP)."
    )
    ip = models.GenericIPAddressField(null=True, blank=True)
    port = models.PositiveIntegerField(null=True, blank=True)
    transport = models.CharField(max_length=3, choices=Transport.choices, default=Transport.TCP)
    hostname = models.CharField(max_length=253, blank=True)
    country = models.CharField(max_length=2, blank=True)
    protocol = models.CharField(max_length=80, blank=True)
    vendor = models.CharField(max_length=120, blank=True)
    product = models.CharField(max_length=120, blank=True)
    version = models.CharField(max_length=80, blank=True)
    identity_by_owner = models.BooleanField(
        default=False, help_text="Someone here wrote the three above: an import never changes them."
    )
    support_ends = models.DateField(
        null=True, blank=True, help_text="Until when its maker fixes it, written by its owner."
    )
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
        ordering = ["kind", "ip", "port", "identifier"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "ip", "port", "transport"],
                condition=models.Q(kind="service"),
                name="unique_asset_per_org",
            ),
            models.UniqueConstraint(
                fields=["organization", "kind", "identifier"],
                condition=~models.Q(kind="service"),
                name="unique_named_asset_per_org",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(kind="service", ip__isnull=False, port__isnull=False)
                    | (~models.Q(kind="service") & ~models.Q(identifier=""))
                ),
                name="asset_kind_has_its_identity",
            ),
        ]

    def __str__(self) -> str:
        return self.endpoint

    @property
    def is_cloud(self) -> bool:
        return self.cloud_account_id is not None or self.discovered_via in CLOUD_SOURCES

    def status_with(self, scope) -> str:
        """Its status once ``scope`` is known: a cloud account confirms it without one."""
        return (
            self.Status.CONFIRMED if scope is not None or self.is_cloud else self.Status.CANDIDATE
        )

    @property
    def is_service(self) -> bool:
        return self.kind == self.Kind.SERVICE

    @property
    def endpoint(self) -> str:
        if not self.is_service:
            return self.identifier
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        return f"{host}:{self.port}/{self.transport}"


def visible(prefix: str = "", now=None) -> models.Q:
    """What an organization sees (ADR 0001): an asset inside a verified scope, or one that a
    connected cloud account reports (ADR 0014). ``prefix`` reaches the asset from another model,
    as ``asset__``."""
    now = now or timezone.now()
    return models.Q(**{f"{prefix}scope__verified_until__gt": now}) | models.Q(
        **{f"{prefix}cloud_account__isnull": False}
    )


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


class DiscoveryRun(models.Model):
    """One discovery of the attack surface that starts from a verified domain."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="discovery_runs"
    )
    scope = models.ForeignKey(Scope, on_delete=models.CASCADE, related_name="discovery_runs")
    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    hostnames_found = models.PositiveIntegerField(default=0)
    addresses_found = models.PositiveIntegerField(default=0)
    confirmed = models.PositiveIntegerField(default=0)
    candidates = models.PositiveIntegerField(default=0)
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return f"Discovery of {self.scope} at {self.started_at:%Y-%m-%d %H:%M}"
