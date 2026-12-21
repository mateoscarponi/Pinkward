"""The vendor access register (ADR 0018): the list of vendors and their ways in, one vendor with
its evidence, one access with its reviews, and what people do with them.

Anyone in the organization reads the register. Analysts record vendors, accesses and reviews and
upload evidence; only analysts and administrators download a file, and only an administrator deletes
one. Every change and every download goes to the activity record.
"""

from __future__ import annotations

from django.conf import settings
from django.contrib import messages
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core import ratelimit
from core.audit import record
from inventory.models import Asset
from knowledge import vendor_access
from orgs.access import org_member_required
from orgs.models import Membership
from remediation.models import Finding
from remediation.views import visible_findings

from . import findings, services
from .forms import AccessForm, EndForm, EvidenceForm, ReviewForm, VendorForm, reachable_assets
from .models import SOON_DAYS, STATES, Vendor, VendorAccess, VendorEvidence, today

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN
# The order of the "Needs attention" list, the worst first.
ATTENTION = ("expired", "overdue", "ending", "review_soon")
SHOWN_PROBLEMS = 3


def _vendor(request, vendor_id) -> Vendor:
    return get_object_or_404(Vendor, organization=request.organization, pk=vendor_id)


def _access(request, access_id) -> VendorAccess:
    return get_object_or_404(
        VendorAccess.objects.select_related("vendor", "owner", "ended_by", "created_by"),
        organization=request.organization,
        pk=access_id,
    )


def _evidence(request, evidence_id) -> VendorEvidence:
    return get_object_or_404(
        VendorEvidence.objects.select_related("vendor"),
        organization=request.organization,
        pk=evidence_id,
    )


def _annotate(access: VendorAccess, on) -> VendorAccess:
    return access.annotate(on)


def _form_data(form) -> dict:
    return {
        key: value for key, value in form.cleaned_data.items() if key not in ("assets", "vendor")
    }


# --- The register ------------------------------------------------------------------------------


def unclaimed_ways_in(organization) -> list[dict]:
    """Systems with an open problem of the remote access or industrial packs that no active vendor
    access reaches: the ones to ask "which vendor uses this?" about."""
    claimed = set(
        VendorAccess.objects.filter(
            organization=organization, status=VendorAccess.Status.ACTIVE
        ).values_list("assets", flat=True)
    )
    claimed.discard(None)
    found = (
        visible_findings(organization)
        .filter(
            status__in=Finding.ACTIVE_STATUSES,
            fingerprint_id__in=findings.way_in_fingerprints(),
            asset__is_decoy=False,
        )
        .exclude(asset_id__in=claimed)
        .order_by("-priority_rank", "-score", "pk")
    )
    rows: dict[int, dict] = {}
    for finding in found:
        rows.setdefault(finding.asset_id, {"asset": finding.asset, "finding": finding})
    return list(rows.values())


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    on = today()
    accesses = [
        _annotate(access, on)
        for access in VendorAccess.objects.filter(organization=organization)
        .select_related("vendor", "owner")
        .prefetch_related("assets")
    ]
    attention = sorted(
        (access for access in accesses if access.current_state in ATTENTION),
        key=lambda access: (
            ATTENTION.index(access.current_state),
            access.ends_on
            if access.current_state in ("expired", "ending")
            else access.next_review_on,
            access.pk,
        ),
    )
    vendors = list(Vendor.objects.filter(organization=organization))
    by_vendor: dict[int, list[VendorAccess]] = {}
    for access in accesses:
        by_vendor.setdefault(access.vendor_id, []).append(access)
    evidence = VendorEvidence.objects.filter(organization=organization).defer("content")
    current = {}
    for item in evidence:
        if item.kind in VendorEvidence.ASSURANCE and item.is_current(on):
            current[item.vendor_id] = current.get(item.vendor_id, 0) + 1
    for vendor in vendors:
        vendor.access_list = by_vendor.get(vendor.pk, [])
        vendor.active_count = sum(access.is_active for access in vendor.access_list)
        vendor.attention_count = sum(
            access.current_state in ATTENTION for access in vendor.access_list
        )
        vendor.current_reports = current.get(vendor.pk, 0)
    counts = dict.fromkeys(STATES, 0)
    for access in accesses:
        counts[access.current_state] += 1
    return render(
        request,
        "vendors/overview.html",
        {
            "organization": organization,
            "vendors": vendors,
            "attention": attention,
            "counts": counts,
            "active": sum(access.is_active for access in accesses),
            "reports_current": sum(1 for vendor in vendors if vendor.current_reports),
            "ai_and_apps": [
                access
                for access in accesses
                if access.is_active and access.method in VendorAccess.AI_AND_APPS
            ],
            "unclaimed": unclaimed_ways_in(organization),
            "soon_days": SOON_DAYS,
            "methods": [
                {"value": value, "label": label, "summary": vendor_access.method(value).summary}
                for value, label in VendorAccess.Method.choices
            ],
            "can_edit": request.membership.has_role(ANALYST),
        },
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def vendor_new(request):
    organization = request.organization
    form = VendorForm(request.POST or None, organization=organization)
    if request.method == "POST" and form.is_valid():
        vendor = services.create_vendor(
            organization, user=request.user, data=form.cleaned_data, request=request
        )
        messages.success(request, f"{vendor.name} is in the register. Now add how they get in.")
        return redirect("vendors:vendor", organization.slug, vendor.pk)
    return render(
        request,
        "vendors/vendor_form.html",
        {"organization": organization, "form": form, "vendor": None},
        status=400 if form.errors else 200,
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def vendor_edit(request, vendor_id):
    organization = request.organization
    vendor = _vendor(request, vendor_id)
    form = VendorForm(request.POST or None, instance=vendor, organization=organization)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        vendor.refresh_from_db()  # the form wrote into it; compare with what was saved
        services.update_vendor(vendor, data=data, request=request)
        messages.success(request, "Saved.")
        return redirect("vendors:vendor", organization.slug, vendor.pk)
    return render(
        request,
        "vendors/vendor_form.html",
        {"organization": organization, "form": form, "vendor": vendor},
        status=400 if form.errors else 200,
    )


@require_GET
@org_member_required()
def vendor_detail(request, vendor_id):
    organization = request.organization
    vendor = _vendor(request, vendor_id)
    on = today()
    accesses = [
        _annotate(access, on)
        for access in vendor.accesses.select_related("owner").prefetch_related("assets")
    ]
    evidence = list(vendor.evidence.select_related("uploaded_by").defer("content"))
    for item in evidence:
        item.current = item.is_current(on)
        item.assurance = item.kind in VendorEvidence.ASSURANCE
    return render(
        request,
        "vendors/vendor.html",
        {
            "organization": organization,
            "vendor": vendor,
            "accesses": accesses,
            "evidence": evidence,
            "evidence_form": EvidenceForm(organization=organization),
            "can_edit": request.membership.has_role(ANALYST),
            "can_admin": request.membership.has_role(ADMIN),
        },
    )


# --- One access --------------------------------------------------------------------------------


def _asset_groups(form, organization) -> list[dict]:
    """The systems to choose from, the ways in first, each with its checkbox."""
    checkboxes = {str(box.data["value"]): box for box in form["assets"]}
    assets = list(reachable_assets(organization))
    entry = findings.ways_in(organization)
    groups = {
        "ways_in": {
            "title": "Ways in that vendors often use",
            "why": "Remote access and industrial or building controllers with an open problem.",
            "items": [],
        },
        "services": {"title": "Other open services", "why": "", "items": []},
        "names": {"title": "Names and addresses", "why": "", "items": []},
        "cloud": {"title": "Cloud storage and code", "why": "", "items": []},
    }
    for asset in assets:
        if asset.pk in entry:
            group = "ways_in"
        elif asset.is_service:
            group = "services"
        elif asset.kind in (Asset.Kind.CLOUD_STORAGE, Asset.Kind.CODE_REPOSITORY):
            group = "cloud"
        else:
            group = "names"
        box = checkboxes.get(str(asset.pk))
        if box is not None:
            groups[group]["items"].append({"asset": asset, "box": box})
    result = []
    for key, group in groups.items():
        if group["items"]:
            group["key"] = key
            group["checked"] = sum(1 for item in group["items"] if item["box"].data["selected"])
            result.append(group)
    return result


def _access_form_page(request, form, *, access=None, status=200):
    organization = request.organization
    return render(
        request,
        "vendors/access_form.html",
        {
            "organization": organization,
            "form": form,
            "access": access,
            "vendor": access.vendor if access else None,
            "groups": _asset_groups(form, organization),
            "methods": [
                {"value": value, "label": label, "summary": vendor_access.method(value).summary}
                for value, label in VendorAccess.Method.choices
            ],
            "has_vendors": Vendor.objects.filter(organization=organization).exists(),
        },
        status=status,
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def access_new(request):
    """A new access. ``?vendor=`` picks the vendor and ``?asset=`` a system it reaches, as the
    vendor's page and a finding's page link here."""
    organization = request.organization
    initial = {}
    vendor_id = request.GET.get("vendor", "")
    if vendor_id.isdigit():
        vendor = Vendor.objects.filter(organization=organization, pk=vendor_id).first()
        if vendor is not None:
            initial["vendor"] = vendor.pk
    asset_id = request.GET.get("asset", "")
    if asset_id.isdigit() and reachable_assets(organization).filter(pk=asset_id).exists():
        initial["assets"] = [int(asset_id)]
    form = AccessForm(request.POST or None, organization=organization, initial=initial)
    if request.method == "POST" and form.is_valid():
        access = services.create_access(
            form.cleaned_data["vendor"],
            user=request.user,
            data=_form_data(form),
            assets=form.cleaned_data["assets"],
            request=request,
        )
        messages.success(request, "The access is in the register.")
        return redirect("vendors:access", organization.slug, access.pk)
    return _access_form_page(request, form, status=400 if form.errors else 200)


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def access_edit(request, access_id):
    organization = request.organization
    access = _access(request, access_id)
    if not access.is_active:
        messages.info(
            request, "This access has ended. Record a new one if the vendor needs it again."
        )
        return redirect("vendors:access", organization.slug, access.pk)
    form = AccessForm(request.POST or None, instance=access, organization=organization)
    if request.method == "POST" and form.is_valid():
        data = _form_data(form)
        assets = form.cleaned_data["assets"]
        access.refresh_from_db()  # the form wrote into it; compare with what was saved
        services.update_access(access, data=data, assets=assets, request=request)
        messages.success(request, "Saved.")
        return redirect("vendors:access", organization.slug, access.pk)
    return _access_form_page(request, form, access=access, status=400 if form.errors else 200)


def _reached(access: VendorAccess, organization) -> list[dict]:
    """The systems the access reaches, with their open problems, the worst first."""
    assets = list(access.assets.all())
    visible_ids = set(
        reachable_assets(organization)
        .filter(pk__in=[a.pk for a in assets])
        .values_list("pk", flat=True)
    )
    open_findings = (
        visible_findings(organization)
        .filter(asset__in=assets, status__in=Finding.ACTIVE_STATUSES)
        .order_by("-priority_rank", "-score", "pk")
    )
    by_asset: dict[int, list[Finding]] = {}
    for finding in open_findings:
        by_asset.setdefault(finding.asset_id, []).append(finding)
    entry = findings.ways_in(organization, [asset.pk for asset in assets])
    rows = []
    for asset in sorted(assets, key=lambda a: (a.pk not in entry, a.kind, a.endpoint)):
        problems = by_asset.get(asset.pk, [])
        rows.append(
            {
                "asset": asset,
                "visible": asset.pk in visible_ids,
                "way_in": asset.pk in entry,
                "problems": problems[:SHOWN_PROBLEMS],
                "more": max(0, len(problems) - SHOWN_PROBLEMS),
            }
        )
    return rows


@require_GET
@org_member_required()
def access_detail(request, access_id):
    organization = request.organization
    access = _annotate(_access(request, access_id), today())
    method = vendor_access.method(access.method)
    reviews = list(access.reviews.select_related("reviewer")[:10])
    texts = {item.id: item.text for item in method.review} if method else {}
    for review in reviews:
        review.confirmed_texts = [texts.get(item, item) for item in review.confirmed]
    return render(
        request,
        "vendors/access.html",
        {
            "organization": organization,
            "access": access,
            "vendor": access.vendor,
            "method": method,
            "reached": _reached(access, organization),
            "reviews": reviews,
            "findings": findings.findings_of(access).order_by("-opened_at", "-pk"),
            "last_reminder": services.last_reminder(access),
            "can_edit": request.membership.has_role(ANALYST) and access.is_active,
            "end_form": EndForm(),
        },
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def access_review(request, access_id):
    organization = request.organization
    access = _annotate(_access(request, access_id), today())
    if not access.is_active:
        messages.info(request, "This access has ended: there is nothing left to review.")
        return redirect("vendors:access", organization.slug, access.pk)
    form = ReviewForm(request.POST or None, access=access)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        services.record_review(
            access,
            user=request.user,
            decision=data["decision"],
            confirmed=data["confirmed"],
            checks=len(form.items),
            ends_on=data["ends_on"],
            note=data["note"],
            request=request,
        )
        if access.is_active:
            messages.success(
                request,
                f"Review recorded. The next one is due by {access.next_review_on:%Y-%m-%d}.",
            )
        else:
            messages.success(
                request, "Review recorded, and the access ended. Make sure it is turned off too."
            )
        return redirect("vendors:access", organization.slug, access.pk)
    return render(
        request,
        "vendors/review.html",
        {
            "organization": organization,
            "access": access,
            "vendor": access.vendor,
            "method": vendor_access.method(access.method),
            "form": form,
        },
        status=400 if form.errors else 200,
    )


@require_POST
@org_member_required(ANALYST)
def access_end(request, access_id):
    organization = request.organization
    access = _access(request, access_id)
    form = EndForm(request.POST)
    if not access.is_active:
        messages.info(request, "This access had already ended.")
    elif form.is_valid():
        services.end_access(
            access, user=request.user, note=form.cleaned_data["note"], request=request
        )
        messages.success(
            request,
            "The access is marked as ended. Make sure it is turned off where it lives too: the "
            "platform cannot do that for you.",
        )
    else:
        messages.error(request, "The note is too long.")
    return redirect("vendors:access", organization.slug, access.pk)


# --- Evidence ----------------------------------------------------------------------------------


@require_POST
@org_member_required(ANALYST)
def evidence_upload(request, vendor_id):
    organization = request.organization
    vendor = _vendor(request, vendor_id)
    limit = settings.VENDOR_EVIDENCE_UPLOADS_PER_HOUR
    if not ratelimit.hit(
        f"vendor-evidence:{organization.pk}:{request.user.pk}", limit=limit, window_seconds=3600
    ):
        messages.error(request, "Too many uploads this hour. Try again later.")
        return redirect("vendors:vendor", organization.slug, vendor.pk)
    form = EvidenceForm(request.POST, request.FILES, organization=organization)
    if not form.is_valid():
        for errors in form.errors.values():
            for error in errors:
                messages.error(request, error)
        return redirect("vendors:vendor", organization.slug, vendor.pk)
    data = form.cleaned_data
    services.upload_evidence(
        vendor,
        user=request.user,
        kind=data["kind"],
        title=data["title"],
        covers_until=data["covers_until"],
        checked=form.checked,
        request=request,
    )
    messages.success(request, "File kept. Nobody but your organization's analysts can download it.")
    return redirect("vendors:vendor", organization.slug, vendor.pk)


@require_GET
@org_member_required(ANALYST)
def evidence_download(request, evidence_id):
    """The file as it was uploaded, as an attachment the browser saves and never shows."""
    evidence = _evidence(request, evidence_id)
    record(
        "vendors.evidence_downloaded",
        request=request,
        organization=request.organization,
        target=evidence,
        vendor=evidence.vendor_id,
        sha256=evidence.sha256,
    )
    response = HttpResponse(bytes(evidence.content), content_type="application/octet-stream")
    response["Content-Disposition"] = f'attachment; filename="{evidence.file_name}"'
    response["Content-Security-Policy"] = "default-src 'none'; sandbox"
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "private, no-store"
    return response


@require_POST
@org_member_required(ADMIN)
def evidence_delete(request, evidence_id):
    evidence = _evidence(request, evidence_id)
    vendor = evidence.vendor
    title = evidence.title
    services.delete_evidence(evidence, request=request)
    messages.success(request, f"{title} was deleted. The activity record keeps its fingerprint.")
    return redirect("vendors:vendor", request.organization.slug, vendor.pk)
