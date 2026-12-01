import json

from django.conf import settings
from django.contrib import messages
from django.db.models import Count, Max
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from inventory.importers import decode_upload
from inventory.views import visible_assets
from knowledge.registry import get_knowledge_base
from orgs.access import org_member_required
from orgs.models import Membership

from .forms import DecoyLogForm, StixExportForm
from .services import import_decoy_events
from .stix import build_bundle

ANALYST = Membership.Role.ANALYST


@require_GET
@org_member_required()
def decoy_overview(request):
    organization = request.organization
    knowledge = get_knowledge_base()
    decoys = visible_assets(organization).filter(is_decoy=True)
    sources = (
        organization.decoy_events.values("src_ip")
        .annotate(events=Count("id"), last=Max("occurred_at"))
        .order_by("-last")[:25]
    )
    suggestions = [fp for fp in knowledge.all() if fp.decoy_template or fp.decoy_notes]
    can_edit = request.membership.has_role(ANALYST)
    return render(
        request,
        "intel/overview.html",
        {
            "organization": organization,
            "decoys": decoys,
            "sources": sources,
            "event_count": organization.decoy_events.count(),
            "suggestions": suggestions,
            "upload_form": DecoyLogForm() if can_edit else None,
            "export_form": StixExportForm() if can_edit else None,
        },
    )


@require_POST
@org_member_required(ANALYST)
def decoy_upload(request):
    form = DecoyLogForm(request.POST, request.FILES)
    if form.is_valid():
        upload = form.cleaned_data["file"]
        if upload.size > settings.IMPORT_MAX_BYTES:
            messages.error(request, "The file is larger than 10 MB.")
        else:
            stream = decode_upload(upload.read(settings.IMPORT_MAX_BYTES))
            result = import_decoy_events(
                request.organization, stream, user=request.user, request=request
            )
            messages.success(
                request,
                f"Imported {result['accepted']} events; {result['rejected']} lines rejected.",
            )
    else:
        messages.error(request, "Choose a file to upload.")
    return redirect("intel:overview", request.organization.slug)


@require_POST
@org_member_required(ANALYST)
def stix_export(request):
    form = StixExportForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a TLP label and a period.")
        return redirect("intel:overview", request.organization.slug)
    bundle = build_bundle(
        request.organization, tlp=form.cleaned_data["tlp"], days=form.cleaned_data["days"]
    )
    record(
        "intel.stix_exported",
        request=request,
        organization=request.organization,
        tlp=form.cleaned_data["tlp"],
        indicators=len(bundle["objects"]) - 2,
    )
    filename = f"decoy-indicators-{request.organization.slug}-{timezone.now():%Y%m%d}.json"
    response = HttpResponse(json.dumps(bundle, indent=2), content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@require_POST
@org_member_required(ANALYST)
def search_engine_run(request):
    """Ask the search engine about the verified scopes now (ADR 0009)."""
    from core import background

    from . import search, tasks

    organization = request.organization
    state = search.status(organization)
    if not state["enabled"]:
        messages.error(request, state["message"])
    elif state["running"]:
        messages.info(request, "A search-engine pass is already running.")
    else:
        record("search_engine.started", request=request, organization=organization)
        background.start(tasks.search_organization, organization.pk, request.user.pk)
        messages.success(
            request,
            f"Asking {state['label']} about your verified scopes. New services appear in the "
            "imports when it ends.",
        )
    return redirect("inventory:imports", organization.slug)
