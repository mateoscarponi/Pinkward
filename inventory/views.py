from django.conf import settings
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.db.models import Max, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership
from remediation import services as remediation
from remediation.models import Finding

from .forms import AssetContextForm, ImportForm
from .importers import PARSERS, ImportFormatError, decode_upload
from .models import Asset
from .services import run_import

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN


def visible_assets(organization):
    """Assets are shown only while the scope that contains them is verified."""
    return Asset.objects.filter(organization=organization, scope__verified_until__gt=timezone.now())


def _imports_context(request, form=None):
    if form is None and request.membership.has_role(ANALYST):
        form = ImportForm()
    return {
        "organization": request.organization,
        "batches": request.organization.import_batches.all()[:20],
        "form": form,
        "has_scope": request.organization.scopes.active().exists(),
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
            PARSERS[source](stream),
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
        visible_assets(request.organization)
        .annotate(top_rank=Max("findings__priority_rank", filter=active))
        .order_by("-top_rank", "ip", "port")
    )
    return render(
        request,
        "inventory/asset_list.html",
        {"organization": request.organization, "assets": assets},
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
            user=request.user,
            request=request,
        )
        messages.success(request, "Asset context updated and findings re-prioritised.")
    else:
        messages.error(request, "Could not update the asset.")
    return redirect("inventory:asset", request.organization.slug, asset.pk)
