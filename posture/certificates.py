"""The certificates of the organization's proven names, and how each looks renewed (R45).

Nothing new is asked to anybody: the certificate logs are the ones discovery already reads, and what
each server shows comes from the TLS check. How a certificate is renewed cannot be seen from
outside, so it is a guess that says what it rests on, and it is *not known* when nothing does.
"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import UTC, date, timedelta

from django.dispatch import receiver
from django.utils import timezone

from inventory.discovery import ct_time
from inventory.signals import discovery_finished

from .models import Certificate
from .signals import checks_finished

KEEP_AFTER_END = timedelta(days=30)
MAX_STORED = 500  # certificates kept from one reading of the logs, the newest first
# The longest a certificate may last by the day it is issued, for browsers to accept it: section
# 6.3.2 of the CA/Browser Forum's Baseline Requirements.
LONGEST = ((date(2029, 3, 15), 47), (date(2027, 3, 15), 100), (date(2026, 3, 15), 200))
BEFORE_LONGEST = 398
# Companies whose certificates are made to be requested and renewed by a program.
AUTOMATIC = ("let's encrypt", "google trust services", "amazon")


def longest_on(day: date) -> int:
    return next((days for since, days in LONGEST if day >= since), BEFORE_LONGEST)


def store_logged(organization, scope, certificates: list[dict], *, now=None) -> None:
    """Keep what the logs say about current certificates."""
    now = now or timezone.now()
    newest = sorted(certificates, key=lambda item: item["not_before"], reverse=True)[:MAX_STORED]
    for item in newest:
        key = {name: item[name] for name in ("issuer", "serial")}
        facts = {name: item[name] for name in ("names", "not_before", "not_after")}
        Certificate.objects.update_or_create(
            organization=organization, **key, defaults={"scope": scope, **facts}
        )
    Certificate.objects.filter(
        organization=organization, not_after__lt=now - KEEP_AFTER_END
    ).delete()


@receiver(discovery_finished)
def after_discovery(sender, run, found, **kwargs):
    store_logged(run.organization, run.scope, found.certificates)


@receiver(checks_finished)
def after_checks(sender, organization, results, checked_at, **kwargs):
    """A certificate a server shows and the logs did not list yet."""
    for result in results:
        shown = result.evidence if result.check_id == "tls" else {}
        starts, ends = ct_time(shown.get("not_before")), ct_time(shown.get("not_after"))
        if shown.get("serial") and shown.get("issuer") and starts and ends:
            Certificate.objects.get_or_create(
                organization=organization,
                issuer=shown["issuer"],
                serial=shown["serial"],
                defaults={
                    "scope": result.asset.scope,
                    "names": [result.asset.identifier],
                    "not_before": starts,
                    "not_after": ends,
                },
            )


def _shown_by(organization) -> dict[tuple[str, str], list[str]]:
    from .services import visible_results

    hosts = defaultdict(list)
    for result in visible_results(organization).filter(check_id="tls").select_related("asset"):
        serial = result.evidence.get("serial")
        if serial:
            hosts[result.evidence.get("issuer", ""), serial].append(result.asset.identifier)
    return hosts


def _judge(row: Certificate) -> None:
    """How a certificate looks renewed, why, and what to do."""
    end = row.not_after.astimezone(UTC).date()
    if row.issuer.lower().startswith(AUTOMATIC):
        row.tone, row.label = "pass", "Looks automatic"
        row.why = f"Certificates of {row.issuer} are made to be renewed by a program."
        row.advice = "Nothing, as long as that program keeps running."
    elif row.lifetime > 100:
        limit = longest_on(end)
        row.tone, row.label = "warn", "Looks renewed by hand"
        row.why = f"It lasts {row.lifetime} days. Most that renew by themselves last 90 or less."
        row.advice = (
            f"Renew it before {end}. The next one can last at most {limit} days, so this comes "
            f"back {math.ceil(365 / limit)} times a year: ask your provider to make it automatic."
        )
    else:
        row.tone, row.label = "neutral", "Not known"
        row.why = "Nothing we can see tells."
        row.advice = "Ask whoever runs this site whether it renews by itself."
    if row.replaced and row.days < 30:
        row.advice = (
            f"A newer certificate exists, but {', '.join(row.shown_by)} still shows this one. "
            "Ask for the new one to be installed."
        )


def overview(organization, *, now=None) -> list[Certificate]:
    """Current certificates for names under a domain verified today, the first to end first. One
    that a newer certificate replaced is left out, unless a server still shows it."""
    now = now or timezone.now()
    certificates = list(
        Certificate.objects.filter(
            organization=organization, scope__in=organization.scopes.active(), not_after__gt=now
        ).order_by("not_after", "pk")
    )
    shown_by = _shown_by(organization)
    rows = []
    for number, row in enumerate(certificates):
        row.shown_by = sorted(shown_by.get((row.issuer, row.serial), []))
        names = set(row.names)
        row.replaced = any(names <= set(later.names) for later in certificates[number + 1 :])
        if row.replaced and not row.shown_by:
            continue
        row.days = (row.not_after - now).days
        _judge(row)
        rows.append(row)
    return rows


def calendar(*, today: date | None = None) -> list[dict]:
    """The limits still to come and the one in force, oldest first."""
    today = today or timezone.localdate()
    rows = [
        {"since": since, "days": days, "times": math.ceil(365 / days), "ahead": since > today}
        for since, days in reversed(LONGEST)
    ]
    current = max((n for n, row in enumerate(rows) if not row["ahead"]), default=0)
    return rows[current:]
