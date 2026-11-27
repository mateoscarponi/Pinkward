from django.http import HttpResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_GET

from core.audit import record
from orgs.access import org_member_required

from . import generator


@require_GET
@org_member_required()
def detection_overview(request):
    items = generator.coverage(request.organization)
    return render(
        request,
        "detection/overview.html",
        {
            "organization": request.organization,
            "items": items,
            "rule_count": sum(len(item.fingerprint.suricata) for item in items),
        },
    )


@require_GET
@org_member_required()
def detection_download(request):
    data = generator.bundle(request.organization)
    record("detection.bundle_downloaded", request=request, organization=request.organization)
    filename = f"detection-{request.organization.slug}-{timezone.now():%Y%m%d}.zip"
    response = HttpResponse(data, content_type="application/zip")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response
