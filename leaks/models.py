"""Addresses of the organization that appear in data other companies lost (research R37).

Only counts are kept: never an address, a name or a password. The list of breaches is public and
the same for everybody.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models

from orgs.models import Organization


class Breach(models.Model):
    """A breach as Have I Been Pwned lists it (CC BY 4.0)."""

    name = models.CharField(max_length=80, primary_key=True)
    title = models.CharField(max_length=120)
    domain = models.CharField(max_length=253, blank=True, db_index=True)
    happened_on = models.DateField(null=True, blank=True)
    added_on = models.DateField()
    has_passwords = models.BooleanField(default=False)
    # Taken by a program on people's own computers, not from one company.
    from_infected_computers = models.BooleanField(default=False)

    class Meta:
        ordering = ["-added_on", "name"]

    def __str__(self) -> str:
        return self.title


class BreachList(models.Model):
    """When the list was read. One row."""

    read_at = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=255, blank=True)

    def __str__(self) -> str:
        return f"Read at {self.read_at}"


class DomainCheck(models.Model):
    """A person looked a proven domain up at Have I Been Pwned and wrote down the counts."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="leak_checks"
    )
    domain = models.CharField(max_length=253)
    checked_on = models.DateField()
    checked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["domain"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "domain"], name="one_leak_check_per_domain"
            )
        ]

    def __str__(self) -> str:
        return self.domain


class LeakedLogins(models.Model):
    """How many addresses of a domain one breach holds, and whether somebody dealt with it."""

    check_of = models.ForeignKey(DomainCheck, on_delete=models.CASCADE, related_name="leaks")
    breach = models.ForeignKey(Breach, on_delete=models.CASCADE, related_name="+")
    addresses = models.PositiveIntegerField()
    handled_on = models.DateField(null=True, blank=True)
    handled_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["-breach__from_infected_computers", "-breach__has_passwords", "-addresses"]
        constraints = [
            models.UniqueConstraint(fields=["check_of", "breach"], name="one_leak_per_breach")
        ]

    def __str__(self) -> str:
        return f"{self.check_of.domain}: {self.breach_id}"
