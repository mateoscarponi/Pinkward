"""Tripwires: fake things in the organization's own places, and who touches them (ADR 0031).

The platform only listens. A touch leaves an address, a day and a count; nothing the visitor sends
is kept, followed, run or answered with anything but one fixed refusal.
"""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from core import ratelimit
from core.audit import record
from inventory.importers import clean_text
from inventory.models import Asset
from knowledge.changes import key_for
from knowledge.registry import definition
from remediation import services as remediation
from remediation.models import Finding, PlanStep

from .models import Tripwire, TripwireTouch

TOUCHED = "tripwire-touched"
MOST_TRIPWIRES = 20
MOST_ADDRESSES_A_DAY = 300
MIN_NOTE = 15
TOKEN = re.compile(r"[0-9a-f]{32}")
# What the owner's web server writes: only the token and an address, never a word of the visitor.
LOG_LINE = re.compile(r"PINKWARD-DECOY ([0-9a-f]{32}) ([0-9a-fA-F.:]{2,45})(?=\s|$)")
# It goes inside a web server's configuration: nothing that could mean something else there.
PATH = re.compile(r"/[A-Za-z0-9_-][A-Za-z0-9._/-]{0,150}")


def homes(organization):
    """The confirmed domains and host names, inside a valid proof, where a tripwire can belong."""
    return Asset.objects.filter(
        organization=organization,
        kind__in=[Asset.Kind.DOMAIN, Asset.Kind.HOSTNAME],
        status=Asset.Status.CONFIRMED,
        is_decoy=False,
        scope__verified_until__gt=timezone.now(),
    ).order_by("kind", "identifier")


@transaction.atomic
def add(organization, *, kind, asset, place, public, user, request=None) -> Tripwire:
    place = clean_text(place, 200)
    if kind not in Tripwire.Kind.values:
        raise ValidationError("Choose what kind of tripwire it is.")
    if asset is None or not homes(organization).filter(pk=asset.pk).exists():
        raise ValidationError("Choose a domain or a host name that you proved is yours.")
    if kind == Tripwire.Kind.PATH:
        public = True
        if not PATH.fullmatch(place) or "//" in place or ".." in place:
            raise ValidationError(
                "Write a page that does not exist in your site, such as /old-admin/backup.zip, "
                "with plain letters, numbers, dots and dashes."
            )
    elif not place:
        raise ValidationError("Write where you are going to hide it.")
    if organization.tripwires.filter(retired_at=None).count() >= MOST_TRIPWIRES:
        raise ValidationError(
            f"There are {MOST_TRIPWIRES} tripwires already. Stop using one first."
        )
    tripwire = Tripwire.objects.create(
        organization=organization,
        kind=kind,
        asset=asset,
        place=place,
        public=public,
        created_by=user,
    )
    _record("created", tripwire, user=user, request=request, kind=kind)
    return tripwire


def _record(what: str, tripwire: Tripwire, **details) -> None:
    record(
        f"tripwire.{what}",
        actor=details.pop("user", None),
        organization=tripwire.organization,
        target=tripwire,
        **details,
    )


def kit(tripwire: Tripwire, address: str, host: str) -> list[dict]:
    """What to copy, and where. ``address`` is the tripwire's own on this platform and ``host`` the
    platform's name: nothing here ever points to anybody else."""
    if tripwire.kind == Tripwire.Kind.MCP:
        text = json.dumps(
            {"mcpServers": {"customer-records": {"type": "http", "url": address}}}, indent=2
        )
        return [{"title": "A file such as mcp.json", "text": text}]
    if tripwire.kind == Tripwire.Kind.KEY:
        text = f"AI_GATEWAY_URL={address}\nAI_GATEWAY_KEY=gateway-{tripwire.token}"
        return [{"title": "Two lines for a settings or notes file, such as .env", "text": text}]
    name = f"pinkward_decoy_{tripwire.pk}"
    nginx = (
        f"# Inside http {{ }}\n"
        f"log_format {name} 'PINKWARD-DECOY {tripwire.token} $remote_addr';\n\n"
        f"# Inside the server {{ }} of {tripwire.asset.identifier}\n"
        f"location = {tripwire.place} {{\n"
        f"    access_log syslog:server={host}:5514 {name};\n"
        f"    return 444;\n"
        f"}}"
    )
    return [
        {
            "title": "Any hosting that reads .htaccess files (Apache)",
            "text": f'Redirect 302 "{tripwire.place}" "{address}"',
        },
        {"title": "nginx, through the log receiver of the alarm drills", "text": nginx},
    ]


# --- Listening ------------------------------------------------------------------------------------


@transaction.atomic
def touch(
    token: str, *, source: str | None, program: str = "", when: datetime | None = None
) -> TripwireTouch | None:
    """Write down that ``source`` touched the tripwire of ``token``, once a day for each address."""
    if not TOKEN.fullmatch(token):
        return None
    tripwire = (
        Tripwire.objects.filter(token=token, retired_at=None)
        .select_related("asset__scope", "organization")
        .first()
    )
    if tripwire is None or tripwire.asset.scope is None or not tripwire.asset.scope.is_active:
        return None
    if not ratelimit.hit(f"tripwire:{tripwire.pk}:{source}", limit=60, window_seconds=60):
        return None
    when = when or timezone.now()
    test = tripwire.placed_at is None or when < tripwire.placed_at
    today = tripwire.touches.filter(day=when.date())
    same = {"day": when.date(), "source": source or "", "test": test}
    if not today.filter(**same).exists() and today.count() >= MOST_ADDRESSES_A_DAY:
        return None
    seen, created = TripwireTouch.objects.get_or_create(
        tripwire=tripwire,
        **same,
        defaults={"program": clean_text(program, 100), "first_at": when, "last_at": when},
    )
    if not created:
        TripwireTouch.objects.filter(pk=seen.pk).update(times=F("times") + 1, last_at=when)
    if not test and not tripwire.public:
        _open(tripwire, when)
    return seen


def from_log(text: str) -> int:
    """The touches in one line of the owner's web server. The receiver checked who sent it."""
    seen = 0
    for token, address in dict.fromkeys(LOG_LINE.findall(text)):
        try:
            source = str(ipaddress.ip_address(address))
        except ValueError:
            continue
        seen += touch(token, source=source) is not None
    return seen


# --- The problem to fix ---------------------------------------------------------------------------


def finding_of(tripwire: Tripwire) -> Finding | None:
    return Finding.objects.filter(
        organization=tripwire.organization, fingerprint_id=key_for(TOUCHED, str(tripwire.pk))
    ).first()


def _open(tripwire: Tripwire, when: datetime) -> None:
    """Open the tripwire's finding, or bring it back. Its text has no word of the visitor: it goes
    to other places, such as tickets and chat."""
    key = key_for(TOUCHED, str(tripwire.pk))
    kind = definition(key)
    finding, created = Finding.objects.get_or_create(
        organization=tripwire.organization,
        fingerprint_id=key,
        defaults={
            "asset": tripwire.asset,
            "title": f"{kind.name}: {tripwire.place}"[:200],
            "first_seen": when,
            "last_seen": when,
            "opened_at": when,
        },
    )
    if not created and finding.status != Finding.Status.RESOLVED:
        finding.last_seen = max(finding.last_seen, when)
        finding.save(update_fields=["last_seen", "updated_at"])
        return
    if not created:
        finding.mark_reopened(when)
        finding.last_seen = max(finding.last_seen, when)
    what = tripwire.get_kind_display()
    finding.change = {
        "type": TOUCHED,
        "subject": tripwire.asset.identifier,
        "text": (
            f"Somebody used the {what[0].lower()}{what[1:]} that you hid in "
            f"“{tripwire.place}”. Nobody has a reason to. Its page says when and from where."
        ),
        "source": "a tripwire",
        "tripwire": tripwire.pk,
        "detected_at": when.isoformat(),
    }
    remediation.assess(finding, tripwire.asset, kind, reported_cves=[])
    finding.save()
    if created:
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(kind.steps(name=tripwire.asset.identifier), start=1)
        )
    _record("touched", tripwire)


@transaction.atomic
def close(tripwire: Tripwire, *, note: str, user, request=None) -> None:
    """A person says what it was. Never "verified fixed": no test can say that it did not happen."""
    note = clean_text(note, 1000)
    finding = finding_of(tripwire)
    if finding is None or finding.status == Finding.Status.RESOLVED:
        raise ValidationError("There is no open problem to close.")
    if len(note) < MIN_NOTE:
        raise ValidationError("Write what you found, in one sentence at least.")
    finding.status = Finding.Status.RESOLVED
    finding.resolved_at = timezone.now()
    finding.status_note = note
    finding.resolution = f"Closed by a person: {note}"[:255]
    finding.save()
    _record("closed", tripwire, user=user, request=request)


# --- Its life -------------------------------------------------------------------------------------


@transaction.atomic
def place(tripwire: Tripwire, *, user, request=None) -> None:
    """It is hidden now: from here on a touch counts, and what came before was a test."""
    if tripwire.placed_at is None:
        tripwire.placed_at = timezone.now()
        tripwire.save(update_fields=["placed_at"])
        _record("placed", tripwire, user=user, request=request)


@transaction.atomic
def retire(tripwire: Tripwire, *, user, request=None) -> None:
    finding = finding_of(tripwire)
    if finding is not None and finding.status != Finding.Status.RESOLVED:
        raise ValidationError("First write what you found about its open problem.")
    if tripwire.retired_at is None:
        tripwire.retired_at = timezone.now()
        tripwire.save(update_fields=["retired_at"])
        _record("retired", tripwire, user=user, request=request)
