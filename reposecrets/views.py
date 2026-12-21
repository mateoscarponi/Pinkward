"""Keys left in code: upload the report of a free tool and follow each key until it is changed."""

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership

from . import reading, services
from .models import FoundSecret, Repository

ANALYST = Membership.Role.ANALYST


@require_GET
@org_member_required()
def overview(request):
    return render(
        request,
        "reposecrets/overview.html",
        {
            "organization": request.organization,
            **services.overview(request.organization),
            "max_megabytes": reading.MAX_BYTES // (1024 * 1024),
            "can_edit": request.membership.has_role(ANALYST),
        },
    )


def _back(request):
    return redirect("reposecrets:overview", request.organization.slug)


@require_POST
@org_member_required(ANALYST)
def report_add(request):
    upload = request.FILES.get("file")
    if not upload:
        messages.error(request, "Choose the report first.")
        return _back(request)
    try:
        result = services.add_report(
            request.organization,
            name=request.POST.get("name", ""),
            # Never more than one byte past the limit is read: the reader refuses a larger file.
            data=upload.read(reading.MAX_BYTES + 1),
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
        return _back(request)
    messages.success(request, f"Read. New keys in {result['repository']}: {result['new']}.")
    if result["unreadable"]:
        messages.warning(
            request, f"{result['unreadable']} results could not be read and are not shown."
        )
    if not result["redacted"]:
        messages.warning(
            request,
            "That report had the keys themselves in it. We did not keep them. Delete the file from "
            "your computer, and next time run the command with --redact.",
        )
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def secret_move(request, secret_id):
    secret = get_object_or_404(
        FoundSecret, repository__organization=request.organization, pk=secret_id
    )
    try:
        services.move(secret, request.POST.get("step", ""), user=request.user, request=request)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def repository_delete(request, repository_id):
    repository = get_object_or_404(Repository, organization=request.organization, pk=repository_id)
    record(
        "reposecrets.repository_removed",
        request=request,
        organization=request.organization,
        target=repository,
    )
    repository.delete()
    return _back(request)
