"""Pages of the organization's own sites, and what a person said about what is in them (ADR 0024).

No page is kept: only the address of each script and link that needs a decision, and a short piece
of any suspicious text, with e-mail addresses and long numbers taken out.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models

from orgs.models import Organization


class WatchedPage(models.Model):
    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="watched_pages"
    )
    host = models.CharField(max_length=253)
    path = models.CharField(max_length=300, default="/")
    takes_payments = models.BooleanField(default=False)
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    added_at = models.DateTimeField(auto_now_add=True)
    tried_at = models.DateTimeField(null=True, blank=True)
    read_at = models.DateTimeField(null=True, blank=True, help_text="The last time it was read.")
    problem = models.CharField(max_length=255, blank=True, help_text="Why it was not read.")
    not_seen = models.JSONField(default=list, blank=True, help_text="What the last reading missed.")
    # The first time a person decided something here: what appears later is a change.
    baseline_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-takes_payments", "host", "path"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "host", "path"], name="one_watched_page_each"
            )
        ]

    def __str__(self) -> str:
        return f"{self.host}{self.path}"


class PageItem(models.Model):
    """A script of the page, or a sign that somebody changed it."""

    class Kind(models.TextChoices):
        SCRIPT = "script", "Script from another site"
        OWN_SCRIPT = "own-script", "Script from your own site"
        INLINE = "inline", "Code written in the page"
        HIDDEN_LINK = "hidden-link", "Link in a part that starts hidden"
        BURIED_LINK = "buried-link", "Link placed outside the screen"
        SOME_LINK = "some-link", "Link that only some visits get"
        MOVED = "moved", "The page sends everybody to another site"
        SENT_AWAY = "sent-away", "Only some visits are sent to another site"
        OTHER_TEXT = "other-text", "Different text for some visits"
        SPAM = "spam", "Words of spam"
        AI_ORDER = "ai-order", "Hidden orders for AI assistants"

    class Decision(models.TextChoices):
        OURS = "ours", "It is ours"
        WRONG = "wrong", "It should not be there"

    page = models.ForeignKey(WatchedPage, on_delete=models.CASCADE, related_name="items")
    kind = models.CharField(max_length=12, choices=Kind.choices)
    key = models.CharField(max_length=340)
    label = models.CharField(max_length=340)
    excerpt = models.CharField(max_length=160, blank=True)
    integrity = models.CharField(max_length=300, blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    misses = models.PositiveSmallIntegerField(default=0)
    present = models.BooleanField(default=True)
    # Since when it waits for a decision: when it appeared, or when its integrity hash changed.
    waiting_since = models.DateTimeField()
    hash_changed = models.BooleanField(default=False)
    decision = models.CharField(max_length=5, choices=Decision.choices, blank=True)
    owner = models.CharField(max_length=120, blank=True)
    reason = models.CharField(max_length=300, blank=True)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    decided_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["kind", "label"]
        constraints = [
            models.UniqueConstraint(fields=["page", "kind", "key"], name="one_page_item_each")
        ]

    def __str__(self) -> str:
        return self.label

    @property
    def is_script(self) -> bool:
        return self.kind in SCRIPTS

    @property
    def is_new(self) -> bool:
        """Undecided, and it was not there when a person looked at the page."""
        baseline = self.page.baseline_at
        return not self.decision and baseline is not None and self.waiting_since > baseline

    @property
    def is_alarm(self) -> bool:
        """Whether it belongs in the problems to fix."""
        if not self.present or self.decision == self.Decision.OURS:
            return False
        return bool(self.decision) or self.is_new or self.kind in STRONG


SCRIPTS = frozenset({PageItem.Kind.SCRIPT, PageItem.Kind.OWN_SCRIPT, PageItem.Kind.INLINE})
# Signs with few honest explanations: they do not wait for somebody to look at the page first.
STRONG = frozenset(
    {
        PageItem.Kind.BURIED_LINK,
        PageItem.Kind.SOME_LINK,
        PageItem.Kind.SENT_AWAY,
        PageItem.Kind.SPAM,
        PageItem.Kind.AI_ORDER,
    }
)


class Chatbot(models.Model):
    """A chatbot of the organization's site: who answers for it, and what a person checked."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="chatbots"
    )
    name = models.CharField(max_length=80)
    pages = models.ManyToManyField(WatchedPage, related_name="chatbots", blank=True)
    first_seen = models.DateTimeField(null=True, blank=True, help_text="Empty: written by hand.")
    last_seen = models.DateTimeField(null=True, blank=True)
    owner = models.CharField(max_length=120, blank=True)
    vendor = models.ForeignKey(
        "vendors.Vendor", null=True, blank=True, on_delete=models.SET_NULL, related_name="chatbots"
    )
    answers = models.JSONField(default=dict, blank=True)
    checked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    checked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(fields=["organization", "name"], name="one_chatbot_each")
        ]

    def __str__(self) -> str:
        return self.name
