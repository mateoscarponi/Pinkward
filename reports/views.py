import csv
import io

from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET

from core.audit import record
from orgs.access import org_member_required

from . import services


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


def _safe_cell(value):
    """Neutralise spreadsheet formulas (CSV injection)."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _csv(rows: list[dict], filename: str) -> HttpResponse:
    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({key: _safe_cell(value) for key, value in row.items()})
    response = HttpResponse(buffer.getvalue(), content_type="text/csv; charset=utf-8")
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
    data = {
        "organization": organization.name,
        "generated_at": report["generated_at"].isoformat(),
        "score": report["score"],
        "history": [
            {
                "day": s.day.isoformat(),
                "score": s.score,
                "exposure": s.exposure_score,
                "posture": s.posture_score,
                "detection": s.detection_score,
                "open_findings": s.open_findings,
            }
            for s in report["history"]
        ],
        "metrics": {k: v for k, v in report["metrics"].items() if k != "open_by_priority"},
        "drills": report["drills"],
        "nist_csf": [
            {"function": f["name"], "gaps": f["gaps"], "met": f["met"], "subcategories": f["rows"]}
            for f in report["frameworks"]["functions"]
        ],
        "cis_controls": report["frameworks"]["cis"],
        "findings": services.findings_export(organization),
        "posture_checks": services.checks_export(organization),
    }
    response = JsonResponse(data, json_dumps_params={"indent": 2})
    response["Content-Disposition"] = 'attachment; filename="report.json"'
    return response
