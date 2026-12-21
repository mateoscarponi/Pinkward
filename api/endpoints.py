"""The answers of ``/api/v1/`` to a program that reads. The organization is the pass's own: no
address names it, so none can name another one."""

from __future__ import annotations

from pathlib import Path

from django.conf import settings
from django.http import Http404, HttpResponse, JsonResponse
from django.views.decorators.http import require_GET

from inventory.models import Asset
from remediation.models import Finding
from remediation.views import visible_findings

from . import data
from .access import Refused, token_required
from .models import ApiToken

CAN = ApiToken.Permission
MAX_ROWS, DEFAULT_ROWS = 200, 50
DESCRIPTION = Path(__file__).with_name("openapi.json")


def _only(request, *names: str) -> None:
    """A mistyped filter must not look like a filter that found everything."""
    unknown = sorted(set(request.GET) - set(names))
    if unknown:
        raise Refused(400, "bad_request", f"Known here: {', '.join(names) or 'no parameters'}.")


def _number(request, name: str, default: int, low: int, high: int) -> int:
    raw = request.GET.get(name, str(default))
    if not (raw.isascii() and raw.isdigit() and len(raw) < 10 and low <= int(raw) <= high):
        raise Refused(400, "bad_request", f"{name} must be a number from {low} to {high}.")
    return int(raw)


def _choice(request, name: str, allowed, default: str | None = None) -> str | None:
    value = request.GET.get(name, default)
    if value is not None and value not in allowed:
        raise Refused(400, "bad_request", f"{name} must be one of: {', '.join(allowed)}.")
    return value


def _page(request, rows, item) -> JsonResponse:
    limit = _number(request, "limit", DEFAULT_ROWS, 1, MAX_ROWS)
    offset = _number(request, "offset", 0, 0, 10**8)
    total = rows.count()
    following = offset + limit
    return JsonResponse(
        {
            "total": total,
            "next_offset": following if following < total else None,
            "items": [item(row) for row in rows[offset:following]],
        }
    )


@token_required(CAN.SUMMARY)
def summary(request):
    _only(request)
    return JsonResponse(data.summary(request.organization))


@token_required(CAN.FINDINGS)
def findings(request):
    _only(request, "status", "priority", "limit", "offset")
    rows = data.findings(
        request.organization,
        status=_choice(request, "status", ["active", *Finding.Status.values], "active"),
        priority=_choice(request, "priority", Finding.Priority.values),
    )
    return _page(request, rows, data.finding_item)


@token_required(CAN.FINDINGS)
def finding(request, finding_id):
    _only(request)
    found = visible_findings(request.organization).filter(pk=finding_id).first()
    if found is None:
        raise Refused(404, "not_found", "There is no such problem.")
    return JsonResponse(data.finding_detail(found, typed_text=request.token.typed_text))


@token_required(CAN.ASSETS)
def assets(request):
    _only(request, "kind", "limit", "offset")
    rows = data.assets(request.organization, kind=_choice(request, "kind", Asset.Kind.values))
    typed = request.token.typed_text
    return _page(request, rows, lambda asset: data.asset_item(asset, typed_text=typed))


@token_required(CAN.CHANGES)
def changes(request):
    _only(request, "days")
    days = _number(request, "days", 7, 1, 90)
    return JsonResponse(data.changes(request.organization, days=days))


@require_GET
def description(request):
    """What the API answers, for programs. It has nothing of any organization."""
    if not settings.API_ENABLED:
        raise Http404
    return HttpResponse(DESCRIPTION.read_text(encoding="utf-8"), content_type="application/json")
