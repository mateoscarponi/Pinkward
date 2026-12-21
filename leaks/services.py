"""The public list of breaches, and the counts people bring from Have I Been Pwned (R37)."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable
from datetime import date

import requests
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from core.audit import record

from .models import Breach, BreachList, DomainCheck, LeakedLogins

MAX_BYTES = 20 * 1024 * 1024  # 1.1 MB on 2026-12-20
MAX_TEXT = 200_000
MOST_ADDRESSES = 1_000_000
LINE = re.compile(r"(.{1,80}?)\s*[:=,\t]\s*(\d{1,7})")


class ListError(Exception):
    pass


def download(url: str) -> bytes:
    """The whole list, the same for everybody: it says nothing about who asks."""
    headers = {"User-Agent": settings.OUTBOUND_USER_AGENT}
    data = b""
    with requests.get(url, headers=headers, timeout=(10, 60), stream=True) as response:
        response.raise_for_status()
        for chunk in response.iter_content(1 << 16):
            data += chunk
            if len(data) > MAX_BYTES:
                raise ListError("the list is unexpectedly large")
    return data


def _breach(item: dict) -> Breach:
    happened = str(item.get("BreachDate") or "")[:10]
    return Breach(
        name=str(item["Name"])[:80],
        title=str(item.get("Title") or item["Name"])[:120],
        domain=str(item.get("Domain") or "").lower()[:253],
        happened_on=date.fromisoformat(happened) if happened else None,
        added_on=date.fromisoformat(str(item["AddedDate"])[:10]),
        has_passwords="Passwords" in (item.get("DataClasses") or []),
        from_infected_computers=bool(item.get("IsStealerLog") or item.get("IsMalware")),
    )


def sync(*, fetch: Callable[[str], bytes] = download) -> BreachList:
    """Read the list again. On any problem the one we have stays, with the reason."""
    known, _ = BreachList.objects.get_or_create(pk=1)
    try:
        items = json.loads(fetch(settings.BREACH_LIST_URL))
        breaches = [
            _breach(item)
            for item in items
            if not (item.get("IsFabricated") or item.get("IsSpamList") or item.get("IsRetired"))
        ]
        if len(breaches) < Breach.objects.count() * 0.9:
            raise ListError("the list shrank")
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError) as exc:
        known.error = f"{exc.__class__.__name__}: {exc}"[:255]
    except ListError as exc:
        known.error = str(exc)[:255]
    else:
        fields = [field.name for field in Breach._meta.fields if not field.primary_key]
        Breach.objects.bulk_create(
            breaches, update_conflicts=True, unique_fields=["name"], update_fields=fields
        )
        known.read_at, known.error = timezone.now(), ""
    known.save()
    return known


def read(text: str) -> dict[str, int]:
    """How many addresses each breach holds, from what a person brings.

    Either the answer of the domain search, ``{"alias": ["Breach", ...]}``, or lines such as
    ``Adobe: 3``. The part before the @ of each address is counted and forgotten: it is not kept,
    logged or repeated in a message.
    """
    if len(text) > MAX_TEXT:
        raise ValidationError("The text is too long.")
    if not text.strip():
        return {}
    names = {}
    for name, title in Breach.objects.values_list("name", "title"):
        names.setdefault(title.casefold(), name)
    names |= {name.casefold(): name for name in Breach.objects.values_list("name", flat=True)}
    counts: Counter[str] = Counter()
    if text.lstrip().startswith("{"):
        try:
            answer = json.loads(text)
        except (ValueError, RecursionError):
            raise ValidationError("This does not look like the answer of a search.") from None
        if not all(isinstance(value, list) for value in answer.values()):
            raise ValidationError("This does not look like the answer of a search.")
        for value in answer.values():
            counts.update({str(name) for name in value})
    else:
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            match = LINE.fullmatch(line.strip())
            if not match:
                raise ValidationError(
                    f"Line {number}: write the name of the breach, a colon and how many addresses."
                )
            counts[match[1].strip()] += int(match[2])
    found: Counter[str] = Counter()
    unknown = 0
    for name, count in counts.items():
        if name.casefold() not in names:
            unknown += 1
        elif count:
            found[names[name.casefold()]] += count
    if unknown:
        # Never the text itself: it may be somebody's address.
        raise ValidationError(
            f"{unknown} of the names are not breaches in the public list. Copy each name as Have "
            "I Been Pwned writes it."
        )
    if any(count > MOST_ADDRESSES for count in found.values()):
        raise ValidationError("One of the numbers is too large.")
    return dict(found)


def domains(organization) -> list[str]:
    """Only domains proven today."""
    active = organization.scopes.active().filter(kind="domain")
    return sorted(active.values_list("value", flat=True))


@transaction.atomic
def write_down(organization, *, domain: str, text: str, user, request=None) -> DomainCheck:
    if domain not in domains(organization):
        raise ValidationError("Choose one of the domains you proved are yours.")
    found = read(text)
    check, _ = DomainCheck.objects.update_or_create(
        organization=organization,
        domain=domain,
        defaults={"checked_on": timezone.localdate(), "checked_by": user},
    )
    check.leaks.exclude(breach__in=list(found)).delete()
    known = {leak.breach_id: leak for leak in check.leaks.all()}
    for name, addresses in found.items():
        leak = known.get(name) or LeakedLogins(check_of=check, breach_id=name, addresses=0)
        if addresses > leak.addresses:
            leak.handled_on = leak.handled_by = None  # more people than the last time
        leak.addresses = addresses
        leak.save()
    record(
        "leaks.domain_checked",
        request=request,
        actor=user,
        organization=organization,
        target=check,
        breaches=len(found),
    )
    return check


def overview(organization) -> list[dict]:
    """Each proven domain with its last look and what was published since."""
    checks = {
        check.domain: check
        for check in DomainCheck.objects.filter(organization=organization).prefetch_related(
            "leaks__breach"
        )
    }
    rows = []
    for domain in domains(organization):
        check = checks.get(domain)
        leaks = list(check.leaks.all()) if check else []
        rows.append(
            {
                "domain": domain,
                "check": check,
                "leaks": leaks,
                "open": sum(leak.handled_on is None for leak in leaks),
                "newer": Breach.objects.filter(added_on__gt=check.checked_on).count()
                if check
                else 0,
                # The organization's own site is in the list of the ones that lost data.
                "own": list(Breach.objects.filter(domain=domain)),
            }
        )
    return rows
