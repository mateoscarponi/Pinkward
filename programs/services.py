"""Joining a program, leaving it, and the program's monthly figures (ADR 0032).

Every step is written to the activity record of the organization it is about, and so is each time
somebody of the program opens figures that count it.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from accounts import second_step
from core.audit import record

from . import figures
from .models import Participation, Program, ProgramMonth, new_code, tidy_code

MAX_DAYS = 365

END_ACTIONS = {
    Participation.EndReason.LEFT: "programs.left",
    Participation.EndReason.EXPIRED: "programs.expired",
    Participation.EndReason.CLOSED: "programs.program_closed",
}


# --- The organization's side ----------------------------------------------------------------------


def find_program(code: str, organization) -> Program | None:
    """The active program of an invitation code. Training and real organizations never mix."""
    return Program.objects.filter(
        code=tidy_code(code), is_active=True, is_training=organization.is_training
    ).first()


def is_in(organization, program: Program) -> bool:
    return (
        Participation.objects.active().filter(organization=organization, program=program).exists()
    )


def join(
    organization, program: Program, *, ends_on, show_name: bool, by, request=None
) -> Participation:
    """Take part, by the decision of an administrator of the organization (the view checks it)."""
    with transaction.atomic():
        current = Participation.objects.open().filter(organization=organization, program=program)
        # One past its end date that the daily check has not closed yet is closed first.
        for lapsed in current.filter(ends_on__lt=timezone.localdate()):
            end(lapsed, reason=Participation.EndReason.EXPIRED)
        participation = Participation.objects.create(
            organization=organization,
            program=program,
            ends_on=ends_on,
            show_name=show_name,
            joined_by=by,
        )
        record(
            "programs.joined",
            request=request,
            actor=by,
            organization=organization,
            target=participation,
            program=program.name,
            run_by=program.run_by,
            ends_on=ends_on,
            show_name=show_name,
        )
    return participation


def change(participation: Participation, *, ends_on, show_name: bool, by, request=None) -> dict:
    """Change the end date or whether the name is shown. Returns what changed, old and new."""
    changes = {}
    for field, value in (("ends_on", ends_on), ("show_name", show_name)):
        old = getattr(participation, field)
        if old != value:
            changes[field] = [str(old), str(value)]
            setattr(participation, field, value)
    if not changes:
        return {}
    if not show_name:
        participation.own_figures = {}
    with transaction.atomic():
        participation.save(update_fields=["ends_on", "show_name", "own_figures"])
        record(
            "programs.changed",
            request=request,
            actor=by,
            organization=participation.organization,
            target=participation,
            program=participation.program.name,
            changes=changes,
        )
    return changes


def end(participation: Participation, *, reason: str, by=None, request=None) -> None:
    """End it now. The line with the organization's name is erased, not only hidden."""
    participation.ended_at = timezone.now()
    participation.end_reason = reason
    participation.counted_in = ""
    participation.own_figures = {}
    with transaction.atomic():
        participation.save(update_fields=["ended_at", "end_reason", "counted_in", "own_figures"])
        record(
            END_ACTIONS[reason],
            request=request,
            actor=by,
            organization=participation.organization,
            target=participation,
            program=participation.program.name,
        )


def close_program(program: Program, *, by=None, request=None) -> None:
    """End every participation of a closed program, each in its organization's record."""
    for participation in program.participations.open().select_related("organization", "program"):
        end(participation, reason=Participation.EndReason.CLOSED, by=by, request=request)


# --- The program's side ---------------------------------------------------------------------------


def programs_of(user):
    """The active programs ``user`` helps to run. The operator of the platform is no exception."""
    return Program.objects.filter(staff=user, is_active=True)


def rotate_code(program: Program, *, request) -> None:
    """A new invitation code. Whoever already joined stays; the old code stops working."""
    program.code = new_code()
    program.save(update_fields=["code"])
    record("programs.code_changed", request=request, target=program, program=program.name)


def _month_start(now: datetime) -> datetime:
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def publish(program: Program, *, now=None, until=None) -> ProgramMonth | None:
    """Freeze the figures of the month that ended, once. An organization counts from the first
    month that begins after it joined, and only if it still takes part. ``until`` is for the
    training data, which cannot wait for a month to end."""
    now = now or timezone.now()
    until = until or _month_start(now)
    period = (_month_start(now) - timedelta(days=1)).strftime("%Y-%m")
    if program.created_at >= until or program.months.filter(period=period).exists():
        return None
    try:
        with transaction.atomic():
            return _publish(program, period, now, until)
    except IntegrityError:  # another request published it first
        return None


def _publish(program: Program, period: str, now, until) -> ProgramMonth:
    problems = {
        participation: figures.watched(participation.organization, participation.joined_at, until)
        for participation in Participation.objects.active(timezone.localdate(now))
        .filter(program=program, joined_at__lt=until)
        .select_related("organization")
    }
    counted = list(problems)
    unnamed = sum(1 for p, found in problems.items() if found and not p.show_name)
    # One or two that stay unnamed would show in the totals once the named lines are subtracted.
    left_out = 0 < unnamed < settings.PUBLIC_STATS_MIN_ORGANIZATIONS
    if left_out:
        counted = [participation for participation in counted if participation.show_name]
    month = ProgramMonth.objects.create(
        program=program,
        period=period,
        as_of=until,
        organizations=len(counted),
        unnamed_left_out=left_out,
        totals=figures.totals([problems[participation] for participation in counted]),
    )
    for participation, found in problems.items():
        named = participation.show_name
        is_counted = named or (month.totals and participation in counted)
        # Skipped if it left, or changed its mind about its name, while this was computed.
        Participation.objects.open().filter(pk=participation.pk, show_name=named).update(
            counted_in=period if is_counted else participation.counted_in,
            own_figures=figures.measure(found) if named else {},
        )
    return month


def named_lines(program: Program, month: ProgramMonth, user) -> list[Participation]:
    """The organizations that chose to show their name, with their line of ``month``."""
    rows = (
        Participation.objects.active()
        .filter(program=program, show_name=True, counted_in=month.period)
        .exclude(own_figures={})
        .select_related("organization")
        .order_by("organization__name")
    )
    # One that asks for a second step this person lacks shows no number (ADR 0023).
    return [row for row in rows if not second_step.is_blocked(user, row.organization)]


def record_read(program: Program, *, what: str, request) -> None:
    """Tell every organization that some month of the program counts that its figures were
    opened. The page and the file both show the earlier months."""
    counted = Participation.objects.active().filter(program=program).exclude(counted_in="")
    for participation in counted.select_related("organization"):
        record(
            "programs.figures_read",
            request=request,
            organization=participation.organization,
            target=participation,
            program=program.name,
            what=what,
        )


def export(program: Program) -> list[dict]:
    """One row per month, totals only: no name, and nothing about a group that is too small."""
    rows = []
    for month in program.months.order_by("period"):
        totals = month.totals
        shares = totals.get("fixed_by", {})
        row = {
            "month": month.period,
            "organizations_counted": month.organizations if totals else None,
            **{f"problems_{key}": totals.get(key) for key in figures.COUNTS},
            **{f"share_fixed_in_{days}_days": shares.get(days) for days in ("7", "30", "90")},
            "days_until_half_were_fixed": totals.get("half_fixed_in_days"),
            "note": f"Problem counts rounded to the nearest {figures.ROUND_TO}"
            if totals
            else "Too few organizations or problems to show",
        }
        rows.append({key: "" if value is None else value for key, value in row.items()})
    return rows


def run_daily(now=None) -> dict[str, int]:
    """Close participations past their end date, then publish the month that ended."""
    now = now or timezone.now()
    lapsed = list(
        Participation.objects.open()
        .filter(ends_on__lt=timezone.localdate(now))
        .select_related("organization", "program")
    )
    for participation in lapsed:
        end(participation, reason=Participation.EndReason.EXPIRED)
    months = [publish(program, now=now) for program in Program.objects.filter(is_active=True)]
    return {"expired": len(lapsed), "published": sum(month is not None for month in months)}
