"""Choose pages, read them once a day and keep what people decide about them (ADR 0024)."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from core.audit import record
from inventory.importers import clean_text
from validation import engine
from validation.egress import EgressGuard, TestingStopped, WindowClosed, resolve
from validation.models import Level, TestingControl, TestRun

from . import chatbots, findings, reader, signs, training
from .models import PageItem, WatchedPage

MOST_PAGES = 10
READ_EVERY = timedelta(hours=23)
# Gone means missing from two whole readings, a day apart: spam is not shown at every visit.
GONE_AFTER_MISSES = 2
GONE_AFTER = timedelta(hours=20)
KEPT_AFTER_GONE = timedelta(days=365)
NO_RULES = "This domain has no signed rules that allow tests at level 1, so we did not read it."
# Reads the page as one kind of visitor.
Look = Callable[[WatchedPage, reader.Visit], reader.Reading]


def proven_domains(organization) -> list:
    return list(organization.scopes.active().filter(kind="domain").select_related("testing_policy"))


def inside(domains: list) -> Callable[[str], bool]:
    return lambda host: any(scope.contains_hostname(host.partition(":")[0]) for scope in domains)


def scope_of(page: WatchedPage, domains: list):
    """The proven domain of the page whose rules allow the most."""
    holding = [scope for scope in domains if scope.contains_hostname(page.host)]
    return max(holding, key=lambda s: engine.policy_for(s).effective_level(), default=None)


# --- Choosing pages -----------------------------------------------------------------------------


def _address(text: str) -> tuple[str, str]:
    text = text.strip()
    try:
        parts = urlsplit(text if "://" in text else f"https://{text}")
        host = (parts.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        port = parts.port
    except ValueError:
        raise ValidationError("Write the address of the page, such as www.example.com.") from None
    if parts.scheme not in ("http", "https") or not host or port not in (None, 80, 443):
        raise ValidationError("Write the address of the page, such as www.example.com.")
    if parts.query or parts.username is not None:
        raise ValidationError(
            "Write the address without what follows the “?”: it often holds somebody's data."
        )
    path = parts.path or "/"
    if len(path) > 300 or clean_text(path, 300) != path or " " in path:
        raise ValidationError("That address is too long or has characters we cannot use.")
    return host, path


@transaction.atomic
def add_page(
    organization, *, address: str, takes_payments: bool, user, request=None
) -> WatchedPage:
    host, path = _address(address)
    if not inside(proven_domains(organization))(host):
        raise ValidationError(f"{host} is not in a domain you proved is yours. Prove it first.")
    pages = WatchedPage.objects.filter(organization=organization)
    if pages.count() >= MOST_PAGES and not pages.filter(host=host, path=path).exists():
        raise ValidationError(f"There are {MOST_PAGES} pages already. Remove one first.")
    page, _ = WatchedPage.objects.get_or_create(
        organization=organization, host=host, path=path, defaults={"added_by": user}
    )
    if page.takes_payments != takes_payments:
        # More kinds of script are listed from now on: they are not new in the page.
        page.takes_payments, page.baseline_at = takes_payments, None
        page.save(update_fields=["takes_payments", "baseline_at"])
    record(
        "pages.added",
        request=request,
        actor=user,
        organization=organization,
        target=page,
        page=str(page),
        takes_payments=takes_payments,
    )
    return page


@transaction.atomic
def remove_page(page: WatchedPage, *, user, request=None) -> None:
    findings.close_all(page, "The page is no longer in the list of pages to read.")
    record(
        "pages.removed",
        request=request,
        actor=user,
        organization=page.organization,
        target=page,
        page=str(page),
    )
    page.delete()


def add_home_pages(organization, user) -> None:
    """The first time, the home page of each proven domain."""
    if not WatchedPage.objects.filter(organization=organization).exists():
        for scope in proven_domains(organization)[:MOST_PAGES]:
            add_page(organization, address=scope.value, takes_payments=False, user=user)


# --- Reading ------------------------------------------------------------------------------------


@transaction.atomic
def _keep(
    page: WatchedPage, found: list[signs.Found], *, whole: bool, every_visit: bool, when: datetime
) -> None:
    """Bring the page's items in line with what was found. Something missing from a reading that
    was cut short is not gone, and neither is a sign while some kind of visit gets no answer."""
    known = {(item.kind, item.key): item for item in page.items.select_for_update()}
    for new in found:
        item = known.pop((new.kind, new.key), None) or PageItem(
            page=page, kind=new.kind, key=new.key, first_seen=when, waiting_since=when
        )
        if item.pk and item.integrity and item.integrity != new.integrity:
            item.decision, item.hash_changed, item.waiting_since = "", True, when
        elif not item.present and not item.decision:
            item.waiting_since = when
        item.label, item.excerpt, item.integrity = new.label, new.excerpt, new.integrity
        item.last_seen, item.misses, item.present = when, 0, True
        item.save()
    if not whole:
        return
    for item in known.values():
        if not (every_visit or item.is_script):
            continue
        item.misses = min(item.misses + 1, 1000)
        if item.misses >= GONE_AFTER_MISSES and item.last_seen <= when - GONE_AFTER:
            item.present = False
        item.save(update_fields=["misses", "present"])
    page.items.filter(present=False, last_seen__lt=when - KEPT_AFTER_GONE).delete()


def read_page(page: WatchedPage, look: Look, is_ours, *, when: datetime | None = None) -> None:
    """Three visits, and one more ordinary one if they differ: pages change by themselves too."""
    when = when or timezone.now()
    page.tried_at = when
    visitor = signs.Visited.of(look(page, reader.VISITOR))
    if visitor.reading.problem:
        page.problem = visitor.reading.problem[:255]
        page.save(update_fields=["tried_at", "problem"])
        return
    visitors = [visitor]
    others = [signs.Visited.of(look(page, visit)) for visit in reader.OTHERS]
    if any(signs.differences(visitors, other, is_ours) for other in others):
        again = signs.Visited.of(look(page, reader.VISITOR))
        if not again.reading.problem:
            visitors.append(again)
    found = signs.find(visitors, others, is_ours, payments=page.takes_payments)
    unanswered = [
        f"{v.reading.visit.label.capitalize()} was not answered: {v.reading.problem}"
        for v in others
        if v.reading.problem
    ]
    cut = []
    if any(not v.complete and not v.reading.problem for v in (*visitors, *others)):
        cut.append("The page is too long, or did not arrive whole: we read only its beginning.")
    if len(found) > signs.MOST_ITEMS:
        cut.append(f"It has {len(found)} things to list. We kept the first {signs.MOST_ITEMS}.")
    page.read_at, page.problem, page.not_seen = when, "", unanswered + cut
    if page.baseline_at is None and not found and not page.not_seen:
        page.baseline_at = when  # nothing to decide about: whatever appears later is new
    page.save(update_fields=["tried_at", "read_at", "problem", "not_seen", "baseline_at"])
    _keep(page, found[: signs.MOST_ITEMS], whole=not cut, every_visit=not unanswered, when=when)
    seen = [visited.page for visited in (*visitors, *others) if visited.page]
    chatbots.follow(page, seen, whole=not cut and not unanswered, when=when)
    findings.sync(page, "It was missing from two readings, a day apart, from this server.")


def _end(run: TestRun, status: str, summary: str) -> None:
    run.status, run.summary, run.finished_at = status, summary, timezone.now()
    run.save()


def _read_domain(scope, pages, is_ours, *, user, sleep, resolver, ask) -> None:
    """The pages of one proven domain, as one test run with its own log of every request."""
    now = timezone.now()
    try:
        run = engine.start_run(scope, user=user, kind=TestRun.Kind.PAGES)
    except ValidationError:
        for page in pages:
            page.tried_at, page.problem = now, NO_RULES
            page.save(update_fields=["tried_at", "problem"])
        return
    run.level = Level.SAFE_ACTIVE  # level 1 only, whatever the rules allow
    run.save(update_fields=["level"])
    guard = EgressGuard(run, resolver=resolver)
    rate = min(engine.guard_rate(run), settings.ACTIVE_TESTING_MAX_PROBES_PER_MINUTE)

    def look(page, visit):
        return reader.read(
            guard,
            page.host,
            page.path,
            visit,
            inside=is_ours,
            pause=lambda: sleep(60 / rate),
            ask=ask,
        )

    done = 0
    try:
        for page in pages:
            read_page(page, look, is_ours)
            done += not page.problem
    except TestingStopped:
        _end(run, TestRun.Status.STOPPED, "Stopped by the emergency stop.")
    except WindowClosed:
        summary = "The testing window closed; nothing more was sent. "
        _end(run, TestRun.Status.REFUSED, summary + engine.window_text(engine.policy_for(scope)))
    else:
        _end(run, TestRun.Status.COMPLETED, f"Read {done} of {len(pages)} web pages.")


def read_all(
    organization, *, pages=None, user=None, sleep=time.sleep, resolver=resolve, ask=None
) -> None:
    if pages is None:
        pages = WatchedPage.objects.filter(organization=organization)
    pages = list(pages)
    domains = proven_domains(organization)
    is_ours = inside(domains)
    if organization.is_training:
        for page in pages:
            read_page(page, training.look_today, is_ours)
        return
    groups: dict[int, tuple] = {}
    for page in pages:
        scope = scope_of(page, domains)
        if scope is None:
            page.problem = "Its domain is no longer proven, so we do not read it."
            page.save(update_fields=["problem"])
            continue
        groups.setdefault(scope.pk, (scope, []))[1].append(page)
    for scope, group in groups.values():
        _read_domain(scope, group, is_ours, user=user, sleep=sleep, resolver=resolver, ask=ask)


def due(now: datetime | None = None) -> dict:
    """For each organization, the pages to read now: a day has passed, the rules allow it and
    their hours are open."""
    now = now or timezone.now()
    if not settings.ACTIVE_TESTING_ENABLED:
        return {}
    stopped = TestingControl.objects.filter(stopped=True).values("organization_id")
    waiting = (
        WatchedPage.objects.filter(organization__is_training=False)
        .filter(Q(tried_at__isnull=True) | Q(tried_at__lte=now - READ_EVERY))
        .exclude(organization__in=stopped)
        .select_related("organization")
    )
    found: dict = {}
    for page in waiting:
        scope = scope_of(page, proven_domains(page.organization))
        if scope is None:
            continue
        policy = engine.policy_for(scope)
        if policy.effective_level() >= Level.SAFE_ACTIVE and policy.in_window(now):
            found.setdefault(page.organization, []).append(page)
    return found


# --- Deciding -----------------------------------------------------------------------------------


@transaction.atomic
def decide(
    page: WatchedPage,
    *,
    item_ids: list[str],
    decision: str,
    owner: str,
    reason: str,
    user,
    request=None,
    when: datetime | None = None,
) -> int:
    """Write down whose each item is and why it is there, or that it should not be."""
    when = when or timezone.now()
    owner, reason = clean_text(owner, 120), clean_text(reason, 300)
    if decision not in PageItem.Decision.values:
        raise ValidationError("Choose whether it is yours or should not be there.")
    items = list(page.items.filter(pk__in=[i for i in item_ids if i.isascii() and i.isdigit()]))
    if not items:
        raise ValidationError("Choose at least one line of the list.")
    if decision == PageItem.Decision.OURS and not (owner and reason):
        raise ValidationError("Write who answers for it and why the page needs it.")
    for item in items:
        item.decision, item.owner, item.reason = decision, owner, reason
        item.decided_by, item.decided_at, item.hash_changed = user, when, False
        item.save()
    if page.baseline_at is None:
        page.baseline_at = when
        page.save(update_fields=["baseline_at"])
    record(
        "pages.decided",
        request=request,
        actor=user,
        organization=page.organization,
        target=page,
        page=str(page),
        decision=decision,
        items=len(items),
    )
    findings.sync(page, "Somebody looked at what was seen and said that it is yours.")
    return len(items)


def overview(organization) -> list[dict]:
    pages = WatchedPage.objects.filter(organization=organization).prefetch_related("items")
    rows = []
    for page in pages:
        items = list(page.items.all())
        for item in items:
            item.page = page  # its baseline, without asking the database for each one
        here = [item for item in items if item.present]
        rows.append(
            {
                "page": page,
                "signs": [item for item in here if not item.is_script],
                "scripts": [item for item in here if item.is_script],
                "gone": [item for item in items if not item.present],
                "alarms": sum(item.is_alarm for item in here),
                "waiting": sum(not item.decision for item in here),
            }
        )
    return rows
