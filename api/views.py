"""The page where an administrator lets a program read the organization, and ends it."""

from __future__ import annotations

import json
from pathlib import Path

from django.conf import settings
from django.contrib import messages
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership

from . import access, pinkward_mcp
from .forms import PassForm
from .models import ApiToken

ADMIN = Membership.Role.ADMIN


def _state(token: ApiToken) -> tuple[str, str]:
    if token.revoked_at:
        return "neutral", "Ended"
    if token.is_expired:
        return "neutral", "Past its last day"
    if token.organization.is_training or access.creator_membership(token) is None:
        return "warn", "Stopped: whoever made it can no longer open this organization"
    return "ok", "Works"


def _program_settings(request) -> str:
    """What to paste in a program that speaks MCP. The pass itself is never written here."""
    server = {
        "command": "python",
        "args": ["the folder where you saved it/pinkward_mcp.py"],
        "env": {
            "PINKWARD_URL": request.build_absolute_uri("/").rstrip("/"),
            "PINKWARD_TOKEN": "paste the pass here",
        },
    }
    return json.dumps({"mcpServers": {"pinkward": server}}, indent=2)


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    tokens = ApiToken.objects.filter(organization=organization).select_related(
        "organization", "created_by"
    )
    return render(
        request,
        "api/overview.html",
        {
            "organization": organization,
            "rows": [{"token": token, "state": _state(token)} for token in tokens[:100]],
            "is_admin": request.membership.has_role(ADMIN),
            "is_on": settings.API_ENABLED,
            "program_settings": _program_settings(request),
            "per_minute": settings.API_REQUESTS_PER_MINUTE,
        },
    )


@never_cache
@require_http_methods(["GET", "POST"])
@org_member_required(ADMIN)  # a consultant's grant never reaches this role (ADR 0019)
def new(request):
    organization = request.organization
    if organization.is_training:
        messages.error(request, "This is a training organization: no program can read it.")
        return redirect("api:overview", organization.slug)
    form = PassForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        said = form.cleaned_data
        token, text = access.issue(
            organization,
            name=said["name"],
            permissions=said["permissions"],
            days=said["days"],
            typed_text=said["typed_text"],
            user=request.user,
            request=request,
        )
        # Shown in this answer and kept nowhere: not in the session, not in a message.
        return render(
            request,
            "api/shown_once.html",
            {
                "organization": organization,
                "token": token,
                "text": text,
                "program_settings": _program_settings(request),
            },
        )
    return render(request, "api/new.html", {"organization": organization, "form": form})


@require_POST
@org_member_required(ADMIN)
def end(request, token_id):
    token = get_object_or_404(ApiToken, organization=request.organization, pk=token_id)
    if token.revoked_at is None:
        token.revoked_at, token.revoked_by = timezone.now(), request.user
        token.save(update_fields=["revoked_at", "revoked_by"])
        record(
            "api.token_revoked",
            request=request,
            organization=request.organization,
            target=token,
            token=token.prefix,
        )
    messages.success(request, "Ended. The program can read nothing from now on.")
    return redirect("api:overview", request.organization.slug)


@require_GET
def mcp_script(request):
    """The small program that joins an AI program to the API, on the person's own computer."""
    if not settings.API_ENABLED:
        raise Http404
    response = HttpResponse(
        Path(pinkward_mcp.__file__).read_text(encoding="utf-8"),
        content_type="text/plain; charset=utf-8",
    )
    response["Content-Disposition"] = 'attachment; filename="pinkward_mcp.py"'
    return response
