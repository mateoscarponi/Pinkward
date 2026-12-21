"""Keys and passwords a free tool found in the organization's own code (research R42).

Only where each one is. Never the key, not even a part of it, nor the text around it, who wrote it
or what they said about it.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models

from orgs.models import Organization

from .kinds import kind_of


def _person():
    return models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )


class Repository(models.Model):
    """A repository, by the name the person gave it, and its last report."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="code_repositories"
    )
    name = models.CharField(max_length=80)
    reported_at = models.DateTimeField()
    reported_by = _person()

    class Meta:
        ordering = ["name"]
        verbose_name_plural = "repositories"
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "name"], name="one_code_repository_per_name"
            )
        ]

    def __str__(self) -> str:
        return self.name


class FoundSecret(models.Model):
    class State(models.TextChoices):
        OPEN = "open", "Change it"
        CHANGED = "changed", "Changed, still in the code"
        CLEANED = "cleaned", "Done"
        NOT_A_KEY = "not_a_key", "Not a real key"

    repository = models.ForeignKey(Repository, on_delete=models.CASCADE, related_name="secrets")
    # Recognises the same one in the next report. Keyed, and made of where it is, never of the key.
    fingerprint = models.CharField(max_length=64, editable=False)
    rule = models.CharField(max_length=80)
    path = models.CharField(max_length=300, blank=True)  # empty: it could not be kept safely
    line = models.PositiveIntegerField(null=True, blank=True)
    commit = models.CharField(max_length=10, blank=True)  # empty: found in the files of today
    committed_on = models.DateField(null=True, blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    state = models.CharField(max_length=10, choices=State.choices, default=State.OPEN)
    changed_on = models.DateField(null=True, blank=True)
    state_by = _person()
    state_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["path", "line", "pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["repository", "fingerprint"], name="one_secret_per_place"
            )
        ]

    def __str__(self) -> str:
        return f"{self.rule} in {self.repository}"

    @property
    def kind(self):
        return kind_of(self.rule)

    @property
    def in_last_report(self) -> bool:
        return self.last_seen >= self.repository.reported_at
