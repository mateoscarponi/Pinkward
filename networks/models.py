from django.conf import settings
from django.db import models

from orgs.models import Organization
from scopes.models import Scope


class NetworkCandidate(models.Model):
    """An address block that may belong to the organization (ADR 0011).

    Found from the organization's own addresses through public registry and routing records. It is
    only a suggestion: nothing in it is tested, and it is shown only to the organization's members,
    until an administrator proves it is theirs and it becomes a verified scope.
    """

    class Status(models.TextChoices):
        CANDIDATE = "candidate", "May be yours"
        VERIFIED = "verified", "Verified"
        SHARED = "shared", "Shared provider"
        TOO_LARGE = "too_large", "Too large to verify here"
        NOT_PROVEN = "not_proven", "Not proven"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="network_candidates"
    )
    network = models.CharField(max_length=43)
    found_via = models.JSONField(default=list, blank=True)  # rdap, routing, announced
    holder = models.CharField(max_length=200, blank=True, help_text="RDAP registrant or name.")
    holder_handle = models.CharField(max_length=120, blank=True)
    network_name = models.CharField(max_length=120, blank=True)
    registry = models.CharField(max_length=200, blank=True, help_text="RDAP server that answered.")
    origin_asn = models.PositiveBigIntegerField(null=True, blank=True)
    # Every AS that announces the block, ``origin_asn`` included: more than one is worth a look.
    origin_asns = models.JSONField(default=list, blank=True)
    as_name = models.CharField(max_length=200, blank=True)
    addresses = models.JSONField(default=list, blank=True)  # the organization's addresses in it
    provider = models.CharField(max_length=100, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.CANDIDATE)
    # The last ownership check, condition by condition, with the reverse names it read.
    evidence = models.JSONField(default=dict, blank=True)
    checked_at = models.DateTimeField(null=True, blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        ordering = ["network"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "network"], name="unique_network_candidate"
            )
        ]

    def __str__(self) -> str:
        return f"{self.network} ({self.get_status_display()})"

    @property
    def version(self) -> int:
        return 6 if ":" in self.network else 4

    @property
    def other_asns(self) -> list[int]:
        return [asn for asn in self.origin_asns if asn != self.origin_asn]


class NetworkRoute(models.Model):
    """The route that carries a verified network, and whether its holder authorized it (RPKI)."""

    class State(models.TextChoices):
        VALID = "valid", "Authorized"
        INVALID = "invalid", "Against the authorization"
        NOT_FOUND = "not_found", "No authorization"
        UNKNOWN = "unknown", "Not known"

    scope = models.OneToOneField(Scope, on_delete=models.CASCADE, related_name="route")
    prefix = models.CharField(max_length=43, blank=True, help_text="Empty: no route was seen.")
    origins = models.JSONField(default=list, blank=True)  # every AS that announces the prefix
    state = models.CharField(max_length=9, choices=State.choices, default=State.UNKNOWN)
    checked_at = models.DateTimeField()

    class Meta:
        ordering = ["scope__value"]

    def __str__(self) -> str:
        return f"{self.scope.value}: {self.get_state_display()}"


class NetworkSearch(models.Model):
    """One run of *Find my networks*: registry and routing records for the known addresses."""

    class Trigger(models.TextChoices):
        SCHEDULE = "schedule", "Weekly monitoring"
        MANUAL = "manual", "Started by a person"
        TRAINING = "training", "Training data"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="network_searches"
    )
    trigger = models.CharField(max_length=8, choices=Trigger.choices)
    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    addresses = models.PositiveIntegerField(default=0, help_text="Own addresses looked up.")
    registry_lookups = models.PositiveIntegerField(default=0)
    routing_lookups = models.PositiveIntegerField(default=0)
    announced_lookups = models.PositiveIntegerField(default=0)
    candidates = models.PositiveIntegerField(default=0)
    new = models.PositiveIntegerField(default=0)
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started_at", "-pk"]

    def __str__(self) -> str:
        return f"Network search for {self.organization} at {self.started_at:%Y-%m-%d %H:%M}"
