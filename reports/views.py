from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET

from core import audit_chain
from core.audit import record
from core.models import AuditEvent
from orgs.access import org_member_required
from orgs.models import Membership

from . import evidence, exports, services

RECENT_EVENTS = 15


@require_GET
@org_member_required()
def executive(request):
    report = services.executive_report(request.organization)
    record("report.viewed", request=request, organization=request.organization)
    return render(
        request,
        "reports/executive.html",
        {"organization": request.organization, "report": report},
    )


def _csv(rows: list[dict], filename: str) -> HttpResponse:
    response = HttpResponse(exports.csv_text(rows), content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@require_GET
@org_member_required()
def export_findings_csv(request):
    record("report.exported", request=request, organization=request.organization, format="csv")
    return _csv(services.findings_export(request.organization), "findings.csv")


@require_GET
@org_member_required()
def export_checks_csv(request):
    record("report.exported", request=request, organization=request.organization, format="csv")
    return _csv(services.checks_export(request.organization), "posture-checks.csv")


@require_GET
@org_member_required()
def export_json(request):
    organization = request.organization
    report = services.executive_report(organization)
    record("report.exported", request=request, organization=organization, format="json")
    response = JsonResponse(
        exports.report_data(organization, report), json_dumps_params={"indent": 2}
    )
    response["Content-Disposition"] = 'attachment; filename="report.json"'
    return response


@require_GET
@org_member_required()
def evidence_pack(request):
    """The report, the evidence per CSF 2.0 subcategory and CIS control, and a manifest of
    hashes, in one ZIP (ADR 0008)."""
    organization = request.organization
    content, manifest = evidence.build(organization)
    record(
        "report.exported",
        request=request,
        organization=organization,
        format="zip",
        files=len(manifest["files"]),
        audit_head=manifest["audit_chain"]["head_hash"],
    )
    response = HttpResponse(content, content_type="application/zip")
    response["Content-Disposition"] = f'attachment; filename="{evidence.filename(organization)}"'
    return response


@require_GET
@org_member_required()
def audit_log(request):
    """Is the organization's audit chain intact, and if not, where does it break?"""
    organization = request.organization
    chain = audit_chain.chain_for(organization.pk)
    report = audit_chain.verify(chain)
    is_admin = request.membership.has_role(Membership.Role.ADMIN)
    recent = []
    if is_admin:  # who did what; never addresses
        recent = list(
            AuditEvent.objects.filter(chain=chain)
            .select_related("actor")
            .order_by("-sequence")[:RECENT_EVENTS]
        )
    return render(
        request,
        "reports/audit.html",
        {
            "organization": organization,
            "report": report,
            "recent": recent,
            "is_admin": is_admin,
        },
    )
