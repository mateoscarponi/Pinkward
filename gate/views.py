"""The page about other programs that ask before they touch your systems."""

from __future__ import annotations

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from core.models import AuditEvent
from core.views import source_file
from orgs.access import org_member_required
from orgs.models import Membership
from validation.egress import Decider

from . import check_scope, services
from .forms import FileForm, NeverForm
from .models import NeverTouch

ADMIN, ANALYST = Membership.Role.ADMIN, Membership.Role.ANALYST


def _page(request, never_form=None):
    organization = request.organization
    never = services.never_entries(organization)
    asked = AuditEvent.objects.filter(organization=organization, action="gate.checked")
    can_see_questions = request.membership.has_role(ANALYST)
    return render(
        request,
        "gate/overview.html",
        {
            "organization": organization,
            "rows": services.rules_now(organization),
            "stopped": Decider(organization).stopped(),
            "never": never,
            "never_form": never_form or NeverForm(initial={"entries": "\n".join(never)}),
            "file_form": FileForm(),
            "is_admin": request.membership.has_role(ADMIN),
            "can_see_questions": can_see_questions,
            "asked": asked.order_by("-sequence")[:20] if can_see_questions else [],
        },
    )


@require_GET
@org_member_required()
def overview(request):
    return _page(request)


@require_POST
@org_member_required(ADMIN)
def never(request):
    form = NeverForm(request.POST)
    if not form.is_valid():
        return _page(request, form)
    entries = form.cleaned_data["entries"]
    NeverTouch.objects.update_or_create(
        organization=request.organization,
        defaults={"entries": entries, "updated_by": request.user},
    )
    record(
        "gate.never_changed",
        request=request,
        organization=request.organization,
        entries=entries,
    )
    messages.success(
        request, "Saved. The next question follows this list. A file you already gave does not."
    )
    return redirect("gate:overview", request.organization.slug)


@require_POST
@org_member_required(ADMIN)
def scope_file(request):
    form = FileForm(request.POST)
    try:
        if not form.is_valid():
            raise ValidationError("Choose how many days the file is good for.")
        text = services.make_file(
            request.organization,
            days=form.cleaned_data["days"],
            user=request.user,
            request=request,
        )
    except ValidationError as problem:
        messages.error(request, problem.messages[0])
        return redirect("gate:overview", request.organization.slug)
    response = HttpResponse(text, content_type="application/json")
    response["Content-Disposition"] = 'attachment; filename="scope.json"'
    response["Cache-Control"] = "no-store"
    return response


@require_GET
def script(request):
    """The program that reads a scope file with no connection."""
    return source_file(check_scope)
