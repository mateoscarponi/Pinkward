from django.contrib import messages
from django.core.exceptions import ValidationError
from django.http import HttpResponse, HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET, require_POST

from core import ratelimit
from core.audit import record
from inventory.models import Asset
from orgs.access import org_member_required
from orgs.models import Membership, Organization

from . import services
from .models import Drill, DrillSettings

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    services.expire(organization)
    drills = list(Drill.objects.filter(organization=organization).select_related("asset")[:50])
    for drill in drills:
        drill.event = services.synthetic_event(drill) if drill.mode == Drill.Mode.EVENT else ""
    is_admin = request.membership.has_role(ADMIN)
    return render(
        request,
        "drills/overview.html",
        {
            "organization": organization,
            "summary": services.summary(organization),
            "coverage": services.coverage_by_technique(organization),
            "candidates": services.candidates(organization),
            "drills": drills,
            "can_launch_event": request.membership.has_role(ANALYST),
            "can_launch_network": is_admin,
            "webhook_url": request.build_absolute_uri(
                reverse("drill_webhook", args=[organization.slug])
            ),
            "secret": services.drill_settings(organization).webhook_secret if is_admin else "",
        },
    )


@require_POST
@org_member_required(ANALYST)
def launch(request, asset_id):
    asset = get_object_or_404(
        Asset.objects.filter(organization=request.organization, kind=Asset.Kind.SERVICE),
        pk=asset_id,
    )
    mode = request.POST.get("mode", Drill.Mode.EVENT)
    if mode not in Drill.Mode.values:
        mode = Drill.Mode.EVENT
    if mode == Drill.Mode.NETWORK and not request.membership.has_role(ADMIN):
        messages.error(request, "Only administrators can launch drills that send traffic.")
        return redirect("drills:overview", request.organization.slug)
    try:
        drill = services.launch(asset, mode=mode, user=request.user, request=request)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        if drill.status == Drill.Status.FAILED:
            messages.error(request, f"The drill could not run: {drill.note}")
        else:
            messages.success(request, f"Drill {drill.token} launched. Did the alert arrive?")
    return redirect("drills:overview", request.organization.slug)


@require_POST
@org_member_required(ANALYST)
def confirm(request, drill_id):
    drill = get_object_or_404(Drill.objects.filter(organization=request.organization), pk=drill_id)
    detected = request.POST.get("detected") == "yes"
    services.confirm(
        drill, detected=detected, source=Drill.Source.MANUAL, user=request.user, request=request
    )
    messages.success(request, "Recorded as detected." if detected else "Recorded as missed.")
    return redirect("drills:overview", request.organization.slug)


@require_POST
@org_member_required(ADMIN)
def rotate_secret(request):
    settings_obj = services.drill_settings(request.organization)
    settings_obj.webhook_secret = DrillSettings._meta.get_field("webhook_secret").default()
    settings_obj.save()
    record("drill.secret_rotated", request=request, organization=request.organization)
    messages.success(request, "Webhook secret rotated. Update your SIEM or log forwarder.")
    return redirect("drills:overview", request.organization.slug)


@csrf_exempt
@require_POST
def webhook(request, org_slug):
    """Alert confirmations from a SIEM (JSON with a token) or a log forwarder (raw lines)."""
    if not ratelimit.hit(f"drill-hook:{org_slug}", limit=120, window_seconds=60):
        return HttpResponse(status=429)
    organization = Organization.objects.filter(slug=org_slug).first()
    if organization is None:
        return HttpResponseForbidden()
    body = request.body[:65536]
    # Read only: a request from outside never creates the settings, and so never a secret.
    stored = DrillSettings.objects.filter(organization=organization).first()
    secret = stored.webhook_secret if stored is not None else ""
    if not secret or not services.verify_signature(
        secret, body, request.headers.get("X-Signature-256", "")
    ):
        return HttpResponseForbidden()
    source = (
        Drill.Source.WEBHOOK if request.content_type == "application/json" else Drill.Source.SYSLOG
    )
    matched = 0
    for token in services.tokens_in(body):
        drill = Drill.objects.filter(organization=organization, token=token).first()
        if drill is not None:
            services.confirm(drill, detected=True, source=source)
            matched += 1
    return JsonResponse({"matched": matched})
