"""Check an organization's look-alike domains (ADR 0010).

1. The brands are the registrable domains of the organization's verified domain scopes.
2. The certificate logs are asked, per brand, for names that contain it (long enough brands) and
   for a window of exact variants; every name in the answers is classified, and only look-alikes
   are kept.
3. Public DNS records say whether each look-alike is registered, has an address and has mail.
4. The facts are stored, and each look-alike's status and finding follow (``findings``).

All questions go to the certificate logs and the configured DNS resolver: nothing is ever sent to
a look-alike. Training organizations answer from recordings (``training``).
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import requests
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from core.audit import record
from inventory import discovery
from knowledge.lookalikes import LookalikeData, get_data
from remediation import combinations
from scopes.models import Scope

from . import findings
from .models import Lookalike, LookalikeCheck
from .variants import Brand, Match, brand_for, classify, lookups, normalise

logger = logging.getLogger(__name__)
MAX_FAILURES = 3  # questions in a row the logs fail before the check stops asking
MAX_ENTRIES = 5000  # certificates read from one answer
MAX_LOOKALIKES = 200  # look-alikes kept from one check, the newest certificates first
MAX_NAMES_SEEN = 10
RECHECK_AFTER = timedelta(days=6)
RUN_TIMEOUT = timedelta(minutes=30)
SPF_SENDS_NOTHING = re.compile(r"^v=spf1\s+-all$")


@dataclass
class Seen:
    """A look-alike in this check's answers."""

    match: Match
    brand: Brand
    scope_id: int
    names: set[str] = field(default_factory=set)
    certificates: set[str] = field(default_factory=set)
    newest_at: datetime | None = None
    newest_issuer: str = ""
    newest_id: str = ""


def brands(organization, data: LookalikeData | None = None) -> list[tuple[Brand, Scope]]:
    """One brand per registrable domain among the organization's verified domains."""
    data = data or get_data()
    result: dict[str, tuple[Brand, Scope]] = {}
    # Sorted here, not by the database: PostgreSQL's collation ignores the dots, so it would put
    # example.com before example.co.uk and the brands would take turns in another order.
    scopes = sorted(
        organization.scopes.active().filter(kind=Scope.Kind.DOMAIN), key=lambda s: s.value
    )
    for scope in scopes:
        brand = brand_for(scope.value, data)
        if brand is not None and brand.domain not in result:
            result[brand.domain] = (brand, scope)
    return list(result.values())


def own_domains(organization) -> set[str]:
    return set(
        organization.scopes.active().filter(kind=Scope.Kind.DOMAIN).values_list("value", flat=True)
    )


def _time(value) -> datetime | None:
    """A crt.sh time (``2026-12-01T10:00:00``, UTC), or None."""
    try:
        moment = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def read_answer(entries, brand: Brand, *, scope_id, own, data, seen: dict[str, Seen]) -> int:
    """Classify every name of a certificate-log answer. Returns how many names were read."""
    read = 0
    for entry in entries[:MAX_ENTRIES] if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        not_before = _time(entry.get("not_before"))
        certificate = str(entry.get("id", ""))[:40]
        raw_names = {line.strip() for line in str(entry.get("name_value", "")).splitlines()}
        raw_names.add(str(entry.get("common_name", "")).strip())
        raw_names.discard("")
        for raw in sorted(raw_names):
            read += 1
            match = classify(raw, brand, data, own=own)
            if match is None:
                continue
            item = seen.setdefault(match.name, Seen(match=match, brand=brand, scope_id=scope_id))
            name = normalise(raw)
            if name and len(item.names) < MAX_NAMES_SEEN:
                item.names.add(name)
            if certificate:
                item.certificates.add(certificate)
            if not_before and (item.newest_at is None or not_before > item.newest_at):
                item.newest_at = not_before
                item.newest_issuer = str(entry.get("issuer_name", ""))[:300]
                item.newest_id = certificate
    return read


def questions(organization, data: LookalikeData, *, limit: int, week: int):
    """(brand, scope, question) for one check, at most ``limit`` in all.

    Every brand long enough gets its name search; the rest of the budget is shared between the
    brands' variant look-ups. The brands take turns going first, a different one each week, so a
    small budget still reaches all of them over the weeks.
    """
    pairs = brands(organization, data)
    if not pairs or limit <= 0:
        return []
    turn = week % len(pairs)
    pairs = pairs[turn:] + pairs[:turn]
    searches = sum(1 for brand, _ in pairs if len(brand.label) >= data.min_search_length)
    share = max(limit - searches, 0) // len(pairs)
    planned = []
    for brand, scope in pairs:
        if len(brand.label) >= data.min_search_length:
            planned.append((brand, scope, f"%{brand.label}%"))
        planned += [
            (brand, scope, question) for question in lookups(brand, data, limit=share, week=week)
        ]
    return planned[:limit]


def collect(
    organization,
    *,
    ct: Callable[[str], list[dict]],
    data: LookalikeData,
    limit: int,
    week: int,
    pace: float,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[dict[str, Seen], int, int, list[str]]:
    """Ask the certificate logs. Returns (look-alikes, questions asked, names read, errors)."""
    own = own_domains(organization)
    seen: dict[str, Seen] = {}
    asked = read = failures = 0
    errors: list[str] = []
    for brand, scope, question in questions(organization, data, limit=limit, week=week):
        if failures >= MAX_FAILURES:
            errors.append(
                "The certificate logs stopped answering; the rest waits for the next check."
            )
            break
        if asked and pace:
            sleep(pace)
        asked += 1
        try:
            answer = ct(question)
        except (requests.RequestException, ValueError, discovery.DiscoveryError) as exc:
            failures += 1
            errors.append(f"Certificate logs: {exc.__class__.__name__} for one question.")
            continue
        failures = 0
        read += read_answer(answer, brand, scope_id=scope.pk, own=own, data=data, seen=seen)
    return seen, asked, read, errors


def dns_facts(name: str, *, lookup: Callable[[str, str], list[str]]) -> dict:
    """Public DNS facts about a look-alike: nothing is sent to its own servers."""
    import ipaddress

    addresses = []
    for rdtype in ("A", "AAAA"):
        for value in lookup(name, rdtype):
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if discovery.is_reportable_address(address):
                addresses.append(str(address))
    mail = lookup(name, "MX")
    null_mx = bool(mail) and all(not host for host in mail)  # RFC 7505: "MX 0 ."
    spf = [txt for txt in lookup(name, "TXT") if txt.lower().startswith("v=spf1")]
    sends = any(not SPF_SENDS_NOTHING.match(" ".join(txt.lower().split())) for txt in spf)
    name_servers = lookup(name, "NS")
    return {
        "ns": name_servers[:10],
        "addresses": addresses[:10],
        "mx": [host for host in mail if host][:10],
        "null_mx": null_mx,
        "spf": spf[0][:300] if spf else "",
        "sends_mail": sends,
    }


def _apply_facts(lookalike: Lookalike, facts: dict, when) -> None:
    lookalike.dns = facts
    lookalike.dns_checked_at = when
    lookalike.has_address = bool(facts["addresses"])
    lookalike.has_mail = bool(facts["mx"]) or facts["sends_mail"]
    lookalike.registered = bool(
        facts["ns"] or facts["addresses"] or facts["mx"] or facts["spf"] or facts["null_mx"]
    )
    lookalike.dns_misses = 0 if lookalike.registered else lookalike.dns_misses + 1


def to_check(organization, seen: dict[str, Seen], *, now, limit: int) -> list[str]:
    """Look-alikes whose DNS to read in this check: new ones, then the oldest checks."""
    known = {
        item.name: item
        for item in Lookalike.objects.filter(organization=organization).exclude(
            status=Lookalike.Status.OURS
        )
    }
    new = sorted(name for name in seen if name not in known)
    due = sorted(
        (
            item
            for item in known.values()
            if item.dns_checked_at is None or item.dns_checked_at <= now - RECHECK_AFTER
        ),
        key=lambda item: (item.dns_checked_at or datetime.min.replace(tzinfo=UTC), item.name),
    )
    return (new + [item.name for item in due])[:limit]


def store(organization, seen: dict[str, Seen], facts: dict[str, dict], *, now) -> dict:
    """Save what this check learned and bring every look-alike's finding in line."""
    recent = now - timedelta(days=settings.LOOKALIKE_RECENT_CERTIFICATE_DAYS)
    counts = {"new": 0, "opened": 0, "reactivated": []}
    for name in sorted(set(seen) | set(facts)):
        item = seen.get(name)
        lookalike = Lookalike.objects.filter(organization=organization, name=name).first()
        if lookalike is None:
            if item is None:
                continue
            lookalike = Lookalike(organization=organization, name=name, first_seen=now)
            counts["new"] += 1
        if item is not None:
            lookalike.scope_id = item.scope_id
            lookalike.imitates = item.brand.domain
            lookalike.display = item.match.display
            lookalike.techniques = list(item.match.techniques)
            lookalike.explanation = item.match.explanation[:300]
            lookalike.names_seen = sorted(set(lookalike.names_seen) | item.names)[:MAX_NAMES_SEEN]
            lookalike.certificates = max(lookalike.certificates, len(item.certificates))
            newest = lookalike.newest_certificate_at
            if item.newest_at and (newest is None or item.newest_at > newest):
                lookalike.newest_certificate_at = item.newest_at
                lookalike.newest_certificate_issuer = item.newest_issuer
                lookalike.newest_certificate_id = item.newest_id
            lookalike.last_seen = now
        if name in facts:
            _apply_facts(lookalike, facts[name], now)
        lookalike.save()
        was_harmless = lookalike.status == Lookalike.Status.HARMLESS
        outcome = findings.sync(lookalike, when=now, recent=recent)
        if was_harmless and lookalike.status != Lookalike.Status.HARMLESS:
            counts["reactivated"].append(lookalike)
        if outcome == "opened":
            counts["opened"] += 1
    return counts


def running(organization):
    return LookalikeCheck.objects.filter(
        organization=organization,
        finished_at__isnull=True,
        started_at__gte=timezone.now() - RUN_TIMEOUT,
    )


def run_check(
    organization,
    *,
    check: LookalikeCheck | None = None,
    user=None,
    trigger: str = LookalikeCheck.Trigger.MANUAL,
    sources: dict | None = None,
    now=None,
    sleep: Callable[[float], None] = time.sleep,
) -> LookalikeCheck:
    """One check: certificate logs, then DNS, then the findings. A check that fails still ends,
    with its error, so it never looks like it is running."""
    if check is None:
        check = LookalikeCheck.objects.create(
            organization=organization, trigger=trigger, started_by=user
        )
    try:
        return _run(organization, check, user=user, sources=sources, now=now, sleep=sleep)
    except Exception:
        check.errors = [*check.errors, "The check failed; the next one starts again."][:20]
        check.finished_at = timezone.now()
        check.save(update_fields=["errors", "finished_at"])
        raise


def _run(organization, check, *, user, sources, now, sleep) -> LookalikeCheck:
    data = get_data()
    now = now or timezone.now()
    if sources is None:
        if organization.is_training:
            from .training import sources as recorded

            sources = recorded(now=now)  # synthetic data never meets live answers
        else:
            sources = {"ct": discovery.ct_search, "lookup": discovery.dns_lookup}
    check.brands = [brand.domain for brand, _ in brands(organization, data)]
    seen, asked, read, errors = collect(
        organization,
        ct=sources["ct"],
        data=data,
        limit=sources.get("limit", settings.LOOKALIKE_MAX_CT_QUERIES),
        week=now.isocalendar().week,
        pace=sources.get("pace", settings.LOOKALIKE_PACE_SECONDS),
        sleep=sleep,
    )
    if len(seen) > MAX_LOOKALIKES:
        errors.append(f"{len(seen) - MAX_LOOKALIKES} look-alikes left for the next check.")
        newest = sorted(
            seen.values(),
            key=lambda item: item.newest_at or datetime.min.replace(tzinfo=UTC),
            reverse=True,
        )
        seen = {item.match.name: item for item in newest[:MAX_LOOKALIKES]}
    names = to_check(organization, seen, now=now, limit=settings.LOOKALIKE_MAX_DNS_CHECKS)
    facts = {name: dns_facts(name, lookup=sources["lookup"]) for name in names}
    with transaction.atomic():
        counts = store(organization, seen, facts, now=now)
        combinations.apply(organization)
    for lookalike in counts["reactivated"]:
        record(
            "lookalike.reactivated",
            organization=organization,
            target=lookalike,
            name=lookalike.name,
            status=lookalike.status,
        )
    check.queries, check.names_seen, check.found = asked, read, len(seen)
    check.new, check.dns_checked = counts["new"], len(facts)
    check.findings_opened = counts["opened"]
    check.errors = errors[:20]
    check.finished_at = timezone.now()
    check.save()
    record(
        "lookalikes.check",
        actor=user,
        organization=organization,
        target=check,
        trigger=check.trigger,
        queries=asked,
        found=check.found,
        new=check.new,
        findings_opened=check.findings_opened,
    )
    return check


# --- People's decisions --------------------------------------------------------------------------


def decide(lookalike: Lookalike, *, status: str, user, note: str = "", request=None) -> None:
    """Mark a look-alike as the organization's own, or as harmless. Closes its finding."""
    if status not in Lookalike.DECIDED:
        raise ValidationError("Choose ours or harmless.")
    note = " ".join(note.split())[:500]
    if status == Lookalike.Status.HARMLESS and len(note) < 10:
        raise ValidationError("Say in a few words why it is harmless.")
    now = timezone.now()
    lookalike.status = status
    lookalike.decided_by, lookalike.decided_at = user, now
    lookalike.decision_note = note
    lookalike.decided_signals = findings.snapshot(lookalike)
    lookalike.save()
    who = user.first_name or user.username
    reason = (
        f"Marked as yours by {who}."
        if status == Lookalike.Status.OURS
        else f"Marked harmless by {who}: {note}"
    )
    findings.close_finding(lookalike, reason, now)
    combinations.apply(lookalike.organization)
    record(
        f"lookalike.marked_{status}",
        request=request,
        actor=user,
        organization=lookalike.organization,
        target=lookalike,
        name=lookalike.name,
    )


def watch_again(lookalike: Lookalike, *, user, request=None) -> None:
    """Undo a decision: the look-alike is judged by its facts again."""
    if not lookalike.is_decided:
        return
    previous = lookalike.status
    lookalike.status = Lookalike.Status.QUIET
    lookalike.decided_by = lookalike.decided_at = None
    lookalike.decision_note = ""
    lookalike.decided_signals = {}
    lookalike.save()
    now = timezone.now()
    recent = now - timedelta(days=settings.LOOKALIKE_RECENT_CERTIFICATE_DAYS)
    findings.sync(lookalike, when=now, recent=recent)
    combinations.apply(lookalike.organization)
    record(
        "lookalike.watched_again",
        request=request,
        actor=user,
        organization=lookalike.organization,
        target=lookalike,
        name=lookalike.name,
        previous=previous,
    )
