"""Both sides of a program: the organization that decides, and the people who run it (ADR 0032)."""

from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from consulting.access import consultant_grant
from core import ratelimit
from orgs.access import org_member_required
from orgs.models import Membership
from reports import exports

from . import figures, services
from .forms import CodeForm, TermsForm
from .models import Participation

ADMIN = Membership.Role.ADMIN
CODES_PER_MINUTE = 10
FIRST_CHOICE_DAYS = 180
PAST_SHOWN = 20
MONTHS_SHOWN = 12


# --- The organization's side ----------------------------------------------------------------------


@require_GET
@org_member_required()
def overview(request):
    if consultant_grant(request) is not None:  # who else helps them is their own business
        raise Http404("Organization not found.")
    organization, now = request.organization, timezone.now()
    participations = Participation.objects.filter(organization=organization)
    current = list(participations.active().select_related("program"))
    for participation in current:
        participation.line = figures.measure(
            figures.watched(organization, participation.joined_at, now)
        )
    past = participations.exclude(pk__in=[row.pk for row in current]).select_related("program")
    return render(
        request,
        "programs/overview.html",
        {
            "organization": organization,
            "current": current,
            "past": past[:PAST_SHOWN],
            "is_admin": request.membership.has_role(ADMIN),
            "form": CodeForm(),
        },
    )


def _program_of_code(request):
    """The program behind the code that was sent, or None with a message that says why."""
    if not ratelimit.hit(
        f"program-code:{request.user.pk}", limit=CODES_PER_MINUTE, window_seconds=60
    ):
        messages.error(request, "Too many codes in a minute. Wait a moment and try again.")
        return None
    program = services.find_program(request.POST.get("code", ""), request.organization)
    if program is None:
        messages.error(request, "No program has this code. Check it with whoever gave it to you.")
    elif services.is_in(request.organization, program):
        messages.info(request, f"You already take part in {program.name}.")
        return None
    return program


def _show_program(request, program, form, status=200):
    now = timezone.now()
    today = figures.measure(figures.watched(request.organization, now, now))
    return render(
        request,
        "programs/join.html",
        {
            "organization": request.organization,
            "program": program,
            "form": form,
            "open_today": today["open"],
        },
        status=status,
    )


@require_POST
@org_member_required(ADMIN)
def look(request):
    """What the program is and what it would see. Nothing is joined yet, and nobody is told."""
    program = _program_of_code(request)
    if program is None:
        return redirect("programs:overview", request.organization.slug)
    ends_on = timezone.localdate() + timedelta(days=FIRST_CHOICE_DAYS)
    return _show_program(request, program, TermsForm(initial={"ends_on": ends_on}))


@require_POST
@org_member_required(ADMIN)
def join(request):
    organization = request.organization
    program = _program_of_code(request)
    if program is None:
        return redirect("programs:overview", organization.slug)
    form = TermsForm(request.POST)
    if not form.is_valid():
        return _show_program(request, program, form, status=400)
    services.join(organization, program, by=request.user, request=request, **form.cleaned_data)
    messages.success(
        request,
        f"{organization.name} now takes part in {program.name}. It is in your activity record, "
        "and you can leave here at any moment.",
    )
    return redirect("programs:overview", organization.slug)


def _participation(request, participation_id) -> Participation:
    return get_object_or_404(
        Participation.objects.active().select_related("program", "organization"),
        organization=request.organization,
        pk=participation_id,
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ADMIN)
def edit(request, participation_id):
    participation = _participation(request, participation_id)
    initial = {
        "show_name": "yes" if participation.show_name else "no",
        "ends_on": participation.ends_on,
    }
    form = TermsForm(request.POST or None, initial=initial)
    if request.method == "POST" and form.is_valid():
        changes = services.change(
            participation, by=request.user, request=request, **form.cleaned_data
        )
        messages.success(
            request, "Saved, and in your activity record." if changes else "Nothing changed."
        )
        return redirect("programs:overview", request.organization.slug)
    return render(
        request,
        "programs/edit.html",
        {"organization": request.organization, "participation": participation, "form": form},
        status=400 if request.method == "POST" else 200,
    )


@require_POST
@org_member_required(ADMIN)
def leave(request, participation_id):
    participation = _participation(request, participation_id)
    services.end(
        participation, reason=Participation.EndReason.LEFT, by=request.user, request=request
    )
    messages.success(
        request,
        f"{request.organization.name} left {participation.program.name}. It is in your activity "
        "record.",
    )
    return redirect("programs:overview", request.organization.slug)


# --- The program's side ---------------------------------------------------------------------------


def _my_program(request, program_id):
    return get_object_or_404(services.programs_of(request.user), pk=program_id)


@require_GET
@login_required
def mine(request):
    programs = list(services.programs_of(request.user))
    if not programs:
        raise Http404("No program.")
    return render(request, "programs/mine.html", {"programs": programs})


@require_GET
@login_required
def program_page(request, program_id):
    program = _my_program(request, program_id)
    services.publish(program)
    services.record_read(program, what="page", request=request)
    months = list(program.months.all()[:MONTHS_SHOWN])
    month = months[0] if months else None
    first_of_month = timezone.localdate().replace(day=1)
    return render(
        request,
        "programs/program.html",
        {
            "program": program,
            "month": month,
            "months": months,
            "lines": services.named_lines(program, month, request.user) if month else [],
            "taking_part": Participation.objects.active().filter(program=program).count(),
            "next_month": (first_of_month + timedelta(days=32)).replace(day=1),
            "min_organizations": settings.PUBLIC_STATS_MIN_ORGANIZATIONS,
            "min_problems": settings.PUBLIC_STATS_MIN_GROUP_SIZE,
            "round_to": figures.ROUND_TO,
        },
    )


@require_GET
@login_required
def program_csv(request, program_id):
    program = _my_program(request, program_id)
    services.publish(program)
    services.record_read(program, what="csv", request=request)
    text = exports.csv_text(services.export(program))
    response = HttpResponse(text, content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="program-{program.pk}.csv"'
    response["Cache-Control"] = "no-store"
    return response


@require_POST
@login_required
def program_code(request, program_id):
    program = _my_program(request, program_id)
    services.rotate_code(program, request=request)
    messages.success(request, "New code made. The old one no longer works; nobody was removed.")
    return redirect("program_staff:page", program.pk)
