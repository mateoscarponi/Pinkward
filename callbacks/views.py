"""Calling back to check: the written procedure, the drills by hand and what they showed."""

from __future__ import annotations

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership

from . import services
from .forms import ProcedureForm, ResultForm
from .models import CallbackDrill, Procedure
from .scenes import SCENES, SITUATIONS

ANALYST = Membership.Role.ANALYST


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    return render(
        request,
        "callbacks/overview.html",
        {
            "organization": organization,
            "procedure": services.procedure_of(organization),
            "waiting": organization.callback_drills.filter(done_at=None),
            "results": services.results(organization),
            "areas": CallbackDrill.Area.choices,
            "scenes": [(scene, SITUATIONS[scene.situation]) for scene in SCENES],
            "next_scene": services.next_scene(organization),
            "can_edit": request.membership.has_role(ANALYST),
        },
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def procedure(request):
    organization = request.organization
    form = ProcedureForm(
        request.POST or None,
        instance=services.procedure_of(organization) or Procedure(organization=organization),
    )
    if request.method == "POST" and form.is_valid():
        written = form.save(commit=False)
        written.written_by = request.user
        written.save()
        record(
            "callbacks.procedure_written",
            request=request,
            organization=organization,
            target=written,
        )
        messages.success(request, "Written. Print it and put it next to the phones.")
        return redirect("callbacks:overview", organization.slug)
    return render(request, "callbacks/procedure.html", {"organization": organization, "form": form})


@require_POST
@org_member_required(ANALYST)
def start(request):
    organization = request.organization
    try:
        drill = services.start(
            organization,
            area=request.POST.get("area", ""),
            scene_id=request.POST.get("scene", ""),
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect("callbacks:overview", organization.slug)
    return redirect("callbacks:drill", organization.slug, drill.pk)


def _waiting(request, callback_id) -> CallbackDrill:
    """Only one without a result: afterwards it is a number in the counts, not a page."""
    return get_object_or_404(
        CallbackDrill, organization=request.organization, pk=callback_id, done_at=None
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def drill(request, callback_id):
    """The scene, the word and the result. A viewer never sees the word."""
    organization = request.organization
    current = _waiting(request, callback_id)
    if request.method == "POST":
        form = ResultForm(request.POST)
        try:
            if not form.is_valid():
                raise ValidationError("Choose what happened, and the minutes from 0 to 600.")
            services.finish(current, **form.cleaned_data, user=request.user, request=request)
        except ValidationError as exc:
            messages.error(request, " ".join(exc.messages))
        else:
            messages.success(request, "Written down. Now talk about it with whoever took part.")
            return redirect("callbacks:overview", organization.slug)
    return render(
        request,
        "callbacks/drill.html",
        {
            "organization": organization,
            "drill": current,
            "procedure": services.procedure_of(organization),
        },
    )


@require_POST
@org_member_required(ANALYST)
def cancel(request, callback_id):
    services.cancel(_waiting(request, callback_id), user=request.user, request=request)
    messages.success(request, "The drill was cancelled and does not count.")
    return redirect("callbacks:overview", request.organization.slug)
