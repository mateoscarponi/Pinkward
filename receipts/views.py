"""Receipts of an organization, and the public pages where anyone checks one."""

from __future__ import annotations

from pathlib import Path

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_GET, require_http_methods

from core import ratelimit
from core.audit import client_ip, record
from orgs.access import org_member_required
from orgs.models import Membership
from remediation.views import visible_findings

from . import check_receipt, services
from .models import Receipt

ADMIN = Membership.Role.ADMIN
CHECKS_PER_MINUTE = 20


def _receipts(organization):
    return Receipt.objects.filter(organization=organization).select_related("fix", "finding")


@require_GET
@org_member_required()
def overview(request):
    rows = []
    for receipt in _receipts(request.organization)[:200]:
        standing, said, _ = services.read(receipt)
        rows.append({"receipt": receipt, "standing": standing, "said": said})
    return render(
        request, "receipts/overview.html", {"organization": request.organization, "rows": rows}
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ADMIN)
def new(request, finding_id):
    organization = request.organization
    finding = get_object_or_404(visible_findings(organization), pk=finding_id)
    problem = ""
    try:
        if request.method == "POST":
            receipt = services.make(
                finding,
                user=request.user,
                show_system=request.POST.get("show_system") == "on",
                request=request,
            )
            messages.success(request, "Receipt made. Download the file: it is what others check.")
            return redirect("receipts:detail", organization.slug, receipt.pk)
        services.proof_for(finding)
    except ValidationError as exc:
        problem = " ".join(exc.messages)
    return render(
        request,
        "receipts/new.html",
        {
            "organization": organization,
            "finding": finding,
            "problem": problem,
            "limits": services.LIMITS,
        },
    )


@require_GET
@org_member_required()
def detail(request, receipt_id):
    receipt = get_object_or_404(_receipts(request.organization), pk=receipt_id)
    standing, said, why = services.read(receipt)
    return render(
        request,
        "receipts/detail.html",
        {
            "organization": request.organization,
            "receipt": receipt,
            "standing": standing,
            "said": said,
            "sections": check_receipt.describe(said) if said else [],
            "why": why,
            "keys_url": request.build_absolute_uri(reverse("receipt_keys")),
        },
    )


@require_GET
@org_member_required()
def download(request, receipt_id):
    receipt = get_object_or_404(_receipts(request.organization), pk=receipt_id)
    record("receipt.downloaded", request=request, organization=request.organization, target=receipt)
    response = HttpResponse(receipt.envelope, content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="receipt-{receipt.reference}.json"'
    response["Cache-Control"] = "no-store"
    return response


# --- For anyone, without signing in: nothing here reads any organization's data -------------------


@require_http_methods(["GET", "POST"])
def check(request):
    """Whether a file is a receipt of this platform. The file is read in memory and not kept."""
    context = {}
    if request.method == "POST":
        if not ratelimit.hit(
            f"receipt-check:{client_ip(request)}", limit=CHECKS_PER_MINUTE, window_seconds=60
        ):
            return render(request, "429.html", status=429)
        upload = request.FILES.get("receipt")
        try:
            if upload is None:
                raise check_receipt.NotValid("Choose the receipt's file, the one ending in .json.")
            said = services.check(upload.read(check_receipt.MAX_BYTES + 1))
        except check_receipt.NotValid as problem:
            context = {"why": str(problem)}
        else:
            context = {"said": said, "sections": check_receipt.describe(said)}
    return render(request, "receipts/check.html", context)


@require_GET
def keys(request):
    return render(request, "receipts/keys.html", services.public_keys())


@require_GET
def keys_json(request):
    return JsonResponse(services.public_keys())


@require_GET
def script(request):
    """The program that checks a receipt with no connection, exactly as this platform runs it."""
    response = HttpResponse(
        Path(check_receipt.__file__).read_text(encoding="utf-8"),
        content_type="text/plain; charset=utf-8",
    )
    response["Content-Disposition"] = 'attachment; filename="check_receipt.py"'
    return response
