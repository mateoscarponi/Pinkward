"""The training organization's leaks: two real, public breaches with made-up counts."""

from __future__ import annotations

from datetime import date, timedelta

from django.utils import timezone

from .models import Breach, DomainCheck, LeakedLogins

BREACHES = (
    ("Adobe", "Adobe", "adobe.com", date(2013, 10, 4), date(2013, 12, 4), False, 3),
    (
        "SynthientStealerLogThreatData",
        "Synthient Stealer Log Threat Data",
        "",
        date(2025, 4, 11),
        date(2025, 10, 21),
        True,
        1,
    ),
)


def record_training_leaks(organization, user=None) -> bool:
    if DomainCheck.objects.filter(organization=organization).exists():
        return False
    scope = organization.scopes.active().filter(kind="domain").order_by("value").first()
    if scope is None:
        return False
    check = DomainCheck.objects.create(
        organization=organization,
        domain=scope.value,
        checked_on=timezone.localdate() - timedelta(days=20),
        checked_by=user,
    )
    for name, title, domain, happened, added, infected, addresses in BREACHES:
        breach, _ = Breach.objects.get_or_create(
            name=name,
            defaults={
                "title": title,
                "domain": domain,
                "happened_on": happened,
                "added_on": added,
                "has_passwords": True,
                "from_infected_computers": infected,
            },
        )
        LeakedLogins.objects.create(check_of=check, breach=breach, addresses=addresses)
    return True
