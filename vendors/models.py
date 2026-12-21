"""The vendor access register (ADR 0018): vendors, the ways each one gets in, their reviews and the
evidence people upload about them.

Everything here is what people record. The platform never scans, tests or looks up anything of a
vendor's (ADR 0001); it reminds the person in charge and opens a finding when an access passes its
end date or its review.
"""

from __future__ import annotations

from datetime import date, timedelta

from django.conf import settings
from django.db import models
from django.utils import timezone

from inventory.models import Asset
from orgs.models import Organization

# How long before a review or an end date the person in charge is reminded.
SOON_DAYS = 14
# Each state of an access, as the pages name it, with the tone of its badge (docs/colors.md).
STATES = {
    "expired": ("Past its end date", "fail"),
    "overdue": ("Review late", "warn"),
    "ending": ("Ends soon", "monitor"),
    "review_soon": ("Review soon", "monitor"),
    "ok": ("In order", "ok"),
    "ended": ("Ended", "neutral"),
}


def today() -> date:
    return timezone.localdate()


class Vendor(models.Model):
    """A company outside the organization that has, or had, a way into it."""

    organization = models.ForeignKey(Organization, on_delete=models.CASCADE, related_name="vendors")
    name = models.CharField(max_length=120)
    service = models.CharField(
        max_length=300, blank=True, help_text="What the vendor does for the organization."
    )
    contact = models.CharField(
        max_length=200,
        blank=True,
        help_text="Who to call at the vendor about security. Optional: a name and a number or "
        "address. Leave it out if you keep contacts elsewhere.",
    )
    notes = models.TextField(blank=True, max_length=2000)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(fields=["organization", "name"], name="unique_vendor_name")
        ]

    def __str__(self) -> str:
        return self.name


class VendorAccess(models.Model):
    """One way a vendor gets in: how, to which systems, who answers for it, and until when."""

    class Method(models.TextChoices):
        VPN = "vpn", "VPN account"
        REMOTE_SUPPORT = "remote_support", "Remote support tool"
        SHARED_ACCOUNT = "shared_account", "Shared account"
        API_KEY = "api_key", "API key"
        AI_AGENT = "ai_agent", "AI tool or agent"
        CONNECTED_APP = "connected_app", "Connected app"
        OTHER = "other", "Another way"

    class Can(models.TextChoices):
        """What an AI tool or a connected app is allowed to do."""

        READ = "read", "Read"
        WRITE = "write", "Change or create"
        SEND = "send", "Send messages"
        DELETE = "delete", "Delete"
        RUN = "run", "Run commands"
        SPEND = "spend", "Spend money"

    # What nobody can take back once it is done.
    NO_WAY_BACK = frozenset({Can.SEND, Can.DELETE, Can.RUN, Can.SPEND})
    AI_AND_APPS = frozenset({Method.AI_AGENT, Method.CONNECTED_APP})

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        ENDED = "ended", "Ended"

    class Every(models.IntegerChoices):
        MONTH = 30, "Every month"
        QUARTER = 90, "Every 3 months"
        HALF_YEAR = 180, "Every 6 months"
        YEAR = 365, "Every year"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="vendor_accesses"
    )
    vendor = models.ForeignKey(Vendor, on_delete=models.CASCADE, related_name="accesses")
    method = models.CharField(max_length=16, choices=Method.choices)
    purpose = models.CharField(max_length=200, help_text="What the vendor uses it for.")
    account = models.CharField(
        max_length=120,
        blank=True,
        help_text="How to recognise it: the account name, the tool's ID or the key's name. Never a "
        "password or the key itself.",
    )
    assets = models.ManyToManyField(Asset, related_name="vendor_accesses", blank=True)
    other_systems = models.CharField(
        max_length=300,
        blank=True,
        help_text="Systems that are not in this list, by name: the mail, the chat, the customer "
        "list. Never a password or a key.",
    )
    can = models.JSONField(default=list, blank=True)
    acts_alone = models.BooleanField(
        default=False, help_text="Nobody approves what it does before it does it."
    )
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="vendor_accesses",
        help_text="The person in your organization who answers for this access.",
    )
    starts_on = models.DateField(default=today)
    ends_on = models.DateField(help_text="When the access must be turned off.")
    review_every = models.PositiveSmallIntegerField(choices=Every.choices, default=Every.QUARTER)
    last_reviewed_on = models.DateField()
    status = models.CharField(max_length=8, choices=Status.choices, default=Status.ACTIVE)
    ended_on = models.DateField(null=True, blank=True)
    ended_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    end_note = models.CharField(max_length=300, blank=True)
    # The reminders already sent, as {"<stage>:<date>": "<when>"}, so each goes out once.
    reminders = models.JSONField(default=dict, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["vendor__name", "method", "pk"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(ends_on__gte=models.F("starts_on")),
                name="vendor_access_ends_after_it_starts",
            )
        ]

    def __str__(self) -> str:
        return f"{self.vendor.name}: {self.get_method_display()}"

    @property
    def is_active(self) -> bool:
        return self.status == self.Status.ACTIVE

    @property
    def is_unwatched(self) -> bool:
        """It can do something nobody can take back, and nobody approves it first."""
        return self.acts_alone and bool(self.NO_WAY_BACK.intersection(self.can))

    @property
    def can_labels(self) -> list[str]:
        return [label for value, label in self.Can.choices if value in self.can]

    @property
    def next_review_on(self) -> date:
        return self.last_reviewed_on + timedelta(days=self.review_every)

    def state(self, on: date | None = None) -> str:
        """``ended``, ``expired`` (past its end date), ``overdue`` (past its review), ``ending``
        or ``review_soon`` (within SOON_DAYS), or ``ok``."""
        on = on or today()
        if not self.is_active:
            return "ended"
        if self.ends_on < on:
            return "expired"
        if self.next_review_on < on:
            return "overdue"
        soon = on + timedelta(days=SOON_DAYS)
        if self.ends_on <= soon:
            return "ending"
        if self.next_review_on <= soon:
            return "review_soon"
        return "ok"

    def annotate(self, on: date | None = None) -> VendorAccess:
        """Set ``current_state``, ``state_label`` and ``state_tone`` for a page."""
        self.current_state = self.state(on)
        self.state_label, self.state_tone = STATES[self.current_state]
        return self


class AccessReview(models.Model):
    """A person went through the checks of one access and decided to keep it or to end it."""

    class Decision(models.TextChoices):
        KEEP = "keep", "Still needed"
        END = "end", "No longer needed: end it"

    access = models.ForeignKey(VendorAccess, on_delete=models.CASCADE, related_name="reviews")
    reviewed_on = models.DateField()
    reviewer = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    decision = models.CharField(max_length=4, choices=Decision.choices)
    # The ids of the checks the reviewer confirmed, from knowledge/vendor_access.yaml.
    confirmed = models.JSONField(default=list, blank=True)
    checks = models.PositiveSmallIntegerField(default=0, help_text="How many checks there were.")
    ends_on = models.DateField(null=True, blank=True, help_text="The end date after the review.")
    note = models.TextField(blank=True, max_length=2000)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-reviewed_on", "-pk"]

    def __str__(self) -> str:
        return f"Review of {self.access} on {self.reviewed_on}"


class VendorEvidence(models.Model):
    """A file someone uploaded about a vendor, such as its SOC 2 report. The platform keeps the
    bytes as they came and never opens them: no parsing, no preview."""

    class Kind(models.TextChoices):
        SOC2 = "soc2", "SOC 2 report"
        ISO27001 = "iso27001", "ISO/IEC 27001 certificate"
        PCI_AOC = "pci_aoc", "PCI DSS attestation of compliance (AOC)"
        PENTEST = "pentest", "Penetration test summary"
        QUESTIONNAIRE = "questionnaire", "Security questionnaire"
        AGREEMENT = "agreement", "Signed agreement"
        OTHER = "other", "Other"

    # Reports and certificates that say how well the vendor protects itself.
    ASSURANCE = frozenset(
        {Kind.SOC2, Kind.ISO27001, Kind.PCI_AOC, Kind.PENTEST, Kind.QUESTIONNAIRE}
    )
    # Without an end date, a report counts as current for this long after it was uploaded.
    CURRENT_DAYS = 365

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="vendor_evidence"
    )
    vendor = models.ForeignKey(Vendor, on_delete=models.CASCADE, related_name="evidence")
    kind = models.CharField(max_length=16, choices=Kind.choices)
    title = models.CharField(max_length=200)
    covers_until = models.DateField(
        null=True,
        blank=True,
        help_text="The end of the period it covers, or the day it expires.",
    )
    file_name = models.CharField(max_length=120)
    content_type = models.CharField(max_length=40)
    size = models.PositiveIntegerField()
    sha256 = models.CharField(max_length=64)
    content = models.BinaryField()
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-uploaded_at", "-pk"]

    def __str__(self) -> str:
        return self.title

    def is_current(self, on: date | None = None) -> bool:
        on = on or today()
        if self.covers_until is not None:
            return self.covers_until >= on
        if self.kind not in self.ASSURANCE:
            # An agreement without an end date holds until someone records one.
            return True
        uploaded = timezone.localdate(self.uploaded_at) if self.uploaded_at else on
        return uploaded + timedelta(days=self.CURRENT_DAYS) >= on
