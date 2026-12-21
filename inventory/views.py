from collections import Counter
from datetime import timedelta

from django.conf import settings
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Max, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from core import background
from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership
from remediation import services as remediation
from remediation.models import Finding
from vulns import support

from . import discovery, scanners, tasks
from .forms import AssetContextForm, ImportForm
from .importers import PARSERS, ImportFormatError, decode_upload
from .models import Asset, DiscoveryRun, visible
from .services import run_import
from .tool_reports import connected

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN


def visible_assets(organization):
    """Assets are shown only while the scope that contains them is verified, or while the cloud
    account that reports them is connected (ADR 0014)."""
    return Asset.objects.filter(visible(), organization=organization)


def visible_services(organization):
    return visible_assets(organization).filter(kind=Asset.Kind.SERVICE)


def _imports_context(request, form=None):
    if form is None and request.membership.has_role(ANALYST):
        form = ImportForm()
    return {
        "organization": request.organization,
        "batches": request.organization.import_batches.all()[:20],
        "form": form,
        "has_scope": request.organization.scopes.active().exists()
        or bool(connected(request.organization)),
    }


@require_GET
@org_member_required()
def import_list(request):
    return render(request, "inventory/imports.html", _imports_context(request))


@require_POST
@org_member_required(ANALYST)
def import_upload(request):
    form = ImportForm(request.POST, request.FILES)
    if not form.is_valid():
        return render(
            request, "inventory/imports.html", _imports_context(request, form), status=400
        )
    upload = form.cleaned_data["file"]
    if upload.size > settings.IMPORT_MAX_BYTES:
        form.add_error("file", "The file is larger than 10 MB.")
        return render(
            request, "inventory/imports.html", _imports_context(request, form), status=400
        )
    source = form.cleaned_data["source"]
    stream = decode_upload(upload.read(settings.IMPORT_MAX_BYTES))
    try:
        batch = run_import(
            request.organization,
            {**PARSERS, **scanners.PARSERS}[source](stream),
            source=source,
            uploaded_by=request.user,
            filename=upload.name,
            complete_snapshot=form.cleaned_data["complete_snapshot"],
            request=request,
        )
    except (ImportFormatError, ValidationError) as exc:
        message = " ".join(exc.messages) if isinstance(exc, ValidationError) else str(exc)
        form.add_error("file", message)
        return render(
            request, "inventory/imports.html", _imports_context(request, form), status=400
        )
    messages.success(request, f"Imported {batch.rows_accepted} rows.")
    return redirect("inventory:batch", request.organization.slug, batch.pk)


@require_GET
@org_member_required()
def batch_detail(request, batch_id):
    batch = get_object_or_404(request.organization.import_batches, pk=batch_id)
    return render(
        request,
        "inventory/batch_detail.html",
        {"organization": request.organization, "batch": batch},
    )


@require_GET
@org_member_required()
def asset_list(request):
    active = Q(findings__status__in=Finding.ACTIVE_STATUSES)
    assets = (
        visible_services(request.organization)
        .annotate(top_rank=Max("findings__priority_rank", filter=active))
        .order_by("-top_rank", "ip", "port")
    )
    states = Counter()
    for asset in assets:
        asset.support = support.status(asset)
        states[asset.support.state] += 1
    return render(
        request,
        "inventory/asset_list.html",
        {"organization": request.organization, "assets": assets, "support": dict(states)},
    )


@require_GET
@org_member_required()
def asset_detail(request, asset_id):
    asset = get_object_or_404(visible_assets(request.organization), pk=asset_id)
    record("asset.viewed", request=request, organization=request.organization, target=asset)
    return render(
        request,
        "inventory/asset_detail.html",
        {
            "organization": request.organization,
            "asset": asset,
            "support": support.status(asset) if asset.is_service or asset.product else None,
            "observations": asset.observations.all()[:10],
            "findings": asset.findings.all(),
            "form": AssetContextForm(instance=asset)
            if request.membership.has_role(ADMIN)
            else None,
        },
    )


@require_POST
@org_member_required(ADMIN)
def asset_update(request, asset_id):
    asset = get_object_or_404(visible_assets(request.organization), pk=asset_id)
    form = AssetContextForm(request.POST, instance=Asset.objects.get(pk=asset.pk))
    if form.is_valid():
        remediation.update_asset_context(
            asset,
            criticality=form.cleaned_data["criticality"],
            exposure_control=form.cleaned_data["exposure_control"],
            is_decoy=form.cleaned_data["is_decoy"],
            identity={key: form.cleaned_data[key] for key in remediation.IDENTITY},
            support_ends=form.cleaned_data["support_ends"],
            user=request.user,
            request=request,
        )
        messages.success(request, "Asset context updated and findings re-prioritised.")
    else:
        messages.error(request, "Could not update the asset.")
    return redirect("inventory:asset", request.organization.slug, asset.pk)


@require_GET
@org_member_required()
def surface(request):
    organization = request.organization
    named = Asset.objects.filter(organization=organization).exclude(kind=Asset.Kind.SERVICE)
    candidates = []
    for asset in named.filter(status=Asset.Status.CANDIDATE).order_by("kind", "identifier"):
        kind, value = discovery.suggested_scope(asset)
        candidates.append(
            {
                "asset": asset,
                "role": discovery.role(asset),
                "scope_kind": kind,
                "scope_value": value,
            }
        )
    shown = list(
        visible_assets(organization).exclude(kind=Asset.Kind.SERVICE).order_by("kind", "identifier")
    )
    for asset in shown:
        asset.role = discovery.role(asset)
    # What a cloud account reports without a verified scope is shown, never tested (ADR 0014).
    confirmed = [asset for asset in shown if asset.scope_id is not None]
    cloud = [asset for asset in shown if asset.scope_id is None]
    providers = sorted(
        {
            provider
            for asset in named.filter(kind=Asset.Kind.EMAIL_DOMAIN)
            for provider in asset.details.get("mail_providers", [])
        }
    )
    return render(
        request,
        "inventory/surface.html",
        {
            "organization": organization,
            "confirmed": confirmed,
            "cloud": cloud,
            "candidates": candidates,
            "blocks": discovery.address_blocks(organization),
            "mail_providers": providers,
            "domain_scopes": [
                scope for scope in organization.scopes.active() if scope.kind == "domain"
            ],
            "runs": DiscoveryRun.objects.filter(organization=organization).select_related("scope")[
                :10
            ],
            "running": running_discoveries(organization).select_related("scope"),
            "can_run": request.membership.has_role(ANALYST),
            "can_add_scope": request.membership.has_role(ADMIN),
        },
    )


@require_POST
@org_member_required(ANALYST)
def discover(request):
    organization = request.organization
    try:
        scope_id = int(request.POST.get("scope", ""))
    except ValueError:
        scope_id = 0
    scope = get_object_or_404(organization.scopes.active(), pk=scope_id, kind="domain")
    if running_discoveries(organization).filter(scope=scope).exists():
        messages.info(request, f"Discovery of {scope.value} is already running.")
        return redirect("inventory:surface", organization.slug)
    run = DiscoveryRun.objects.create(
        organization=organization, scope=scope, started_by=request.user
    )
    record("discovery.started", request=request, organization=organization, target=run)
    background.start(tasks.discover_scope, scope.pk, False, run.pk)
    messages.success(
        request, f"Discovery of {scope.value} started. Results appear here when it ends."
    )
    return redirect("inventory:surface", organization.slug)


DISCOVERY_TIMEOUT = timedelta(minutes=10)


def running_discoveries(organization):
    """Discoveries still working. One that has not ended after ten minutes is not waited for."""
    return DiscoveryRun.objects.filter(
        organization=organization,
        finished_at__isnull=True,
        started_at__gte=timezone.now() - DISCOVERY_TIMEOUT,
    )
