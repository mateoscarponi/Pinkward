import ipaddress
import json
import logging

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Count, Max, Q, Sum
from django.http import HttpResponse
from django.http.request import split_domain_port
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from core.audit import client_ip, record
from inventory.importers import decode_upload
from inventory.views import visible_assets
from knowledge.registry import get_knowledge_base
from orgs.access import org_member_required
from orgs.models import Membership

from . import tripwires
from .forms import DecoyLogForm, StixExportForm, TripwireForm
from .models import Tripwire
from .services import import_decoy_events
from .stix import build_bundle

ANALYST = Membership.Role.ANALYST
logger = logging.getLogger(__name__)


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


@csrf_exempt
def listen(request, token):
    """Where a tripwire leads. Everybody gets the same refusal, whether the token exists or not, and
    what they send is never read."""
    try:
        tripwires.touch(
            token, source=client_ip(request), program=request.headers.get("User-Agent", "")
        )
    except Exception:  # an error page would answer differently
        logger.exception("A touch of a tripwire was not written down")
    return HttpResponse('{"error": "unauthorized"}', status=401, content_type="application/json")


@require_GET
@org_member_required()
def tripwire_list(request):
    organization = request.organization
    after = Q(touches__test=False)
    rows = organization.tripwires.select_related("asset__scope").annotate(
        times=Sum("touches__times", filter=after), last=Max("touches__last_at", filter=after)
    )
    can_edit = request.membership.has_role(ANALYST)
    return render(
        request,
        "intel/tripwires.html",
        {
            "organization": organization,
            "rows": [{"tripwire": row, "finding": tripwires.finding_of(row)} for row in rows],
            "form": TripwireForm(organization=organization) if can_edit else None,
            "most": tripwires.MOST_TRIPWIRES,
            "retention": settings.DECOY_EVENT_RETENTION_DAYS,
        },
    )


@require_POST
@org_member_required(ANALYST)
def tripwire_add(request):
    organization = request.organization
    form = TripwireForm(request.POST, organization=organization)
    if not form.is_valid():
        messages.error(request, "Choose the kind and the domain, and write where it goes.")
        return redirect("intel:tripwires", organization.slug)
    try:
        tripwire = tripwires.add(
            organization, **form.cleaned_data, user=request.user, request=request
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return redirect("intel:tripwires", organization.slug)
    messages.success(request, "Made. Now hide it, try it once and say that it is in place.")
    return redirect("intel:tripwire", organization.slug, tripwire.pk)


def _tripwire(request, tripwire_id) -> Tripwire:
    return get_object_or_404(
        Tripwire.objects.select_related("asset__scope"),
        organization=request.organization,
        pk=tripwire_id,
    )


def _only_here(host: str) -> bool:
    """Whether the platform's own name works only on this computer or inside this network."""
    try:
        return not ipaddress.ip_address(host.strip("[]")).is_global
    except ValueError:
        return "." not in host or host.endswith((".localhost", ".local", ".internal"))


@require_GET
@org_member_required()
def tripwire_detail(request, tripwire_id):
    tripwire = _tripwire(request, tripwire_id)
    host, _ = split_domain_port(request.get_host())
    can_edit = request.membership.has_role(ANALYST)
    # Whoever knows the address can touch it, so only those who place tripwires see it.
    address = request.build_absolute_uri(reverse("tripwire", args=[tripwire.token]))
    return render(
        request,
        "intel/tripwire.html",
        {
            "organization": request.organization,
            "tripwire": tripwire,
            "address": address if can_edit else "",
            "kit": tripwires.kit(tripwire, address, host) if can_edit else [],
            "only_here": _only_here(host),
            "touches": tripwire.touches.filter(test=False)[:100],
            "tests": tripwire.touches.filter(test=True)[:5],
            "finding": tripwires.finding_of(tripwire),
            "can_edit": can_edit,
        },
    )


@require_POST
@org_member_required(ANALYST)
def tripwire_change(request, tripwire_id):
    """It is in place, what was found about it, or that it is no longer used."""
    tripwire = _tripwire(request, tripwire_id)
    action = request.POST.get("action")
    who = {"user": request.user, "request": request}
    try:
        if action == "place":
            tripwires.place(tripwire, **who)
            messages.success(request, "Written down. From now on, every touch counts.")
        elif action == "close":
            tripwires.close(tripwire, note=request.POST.get("note", ""), **who)
            messages.success(request, "Closed, with your note.")
        elif action == "retire":
            tripwires.retire(tripwire, **who)
            messages.success(request, "We no longer listen to it. Take it out of its place too.")
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return redirect("intel:tripwire", request.organization.slug, tripwire.pk)
