"""Package names: upload a dependency file, and see which names look risky and what to do."""

from django.contrib import messages
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership

from . import reading, services
from .models import PackageChoice, PackageFile, PackageName
from .verdicts import SETTLED_BY_PERSON

ANALYST = Membership.Role.ANALYST


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    counts = services.counts(organization)
    return render(
        request,
        "packages/overview.html",
        {
            "organization": organization,
            "groups": services.groups(organization),
            "files": PackageFile.objects.filter(organization=organization),
            "total": sum(counts.values()),
            "counts": counts,
            "registries": services.registries(organization),
            "choices": PackageChoice.objects.filter(organization=organization),
            "kinds": PackageFile.Kind.choices,
            "settled_by_person": SETTLED_BY_PERSON,
            "max_megabytes": reading.MAX_BYTES // (1024 * 1024),
            "can_edit": request.membership.has_role(ANALYST),
        },
    )


def _back(request):
    return redirect("packages:overview", request.organization.slug)


@require_POST
@org_member_required(ANALYST)
def file_add(request):
    upload = request.FILES.get("file")
    kind = request.POST.get("kind", "")
    if upload:
        # Never more than one byte past the limit is read: a larger file is refused by the reader.
        data = upload.read(reading.MAX_BYTES + 1)
        kind = kind or reading.kind_of(upload.name or "")
    else:
        data = request.POST.get("text", "").encode()
    try:
        file = services.add_file(
            request.organization,
            project=request.POST.get("project", ""),
            kind=kind,
            data=data,
            own_index=request.POST.get("own_index") == "on",
            user=request.user,
            request=request,
        )
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    else:
        messages.success(
            request, f"Read. Packages in it: {file.names.count()}. The file itself was not kept."
        )
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def file_delete(request, file_id):
    file = get_object_or_404(PackageFile, organization=request.organization, pk=file_id)
    record("packages.file_removed", request=request, organization=request.organization, target=file)
    file.delete()
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def name_confirm(request, name_id):
    name = get_object_or_404(PackageName, file__organization=request.organization, pk=name_id)
    try:
        services.choose(request.organization, name, user=request.user, request=request)
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return _back(request)


@require_POST
@org_member_required(ANALYST)
def choice_delete(request, choice_id):
    choice = get_object_or_404(PackageChoice, organization=request.organization, pk=choice_id)
    record(
        "packages.name_unconfirmed",
        request=request,
        organization=request.organization,
        target=choice,
        name=choice.name,
    )
    choice.delete()
    return _back(request)
