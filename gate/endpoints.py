"""``POST /api/v1/check``: the question a program asks before it touches a system (ADR 0030)."""

from __future__ import annotations

from django.http import JsonResponse

from api.access import Refused, token_required
from api.models import ApiToken
from receipts.check_receipt import NotValid, strict_json

from . import services

MAX_QUESTION = 4096


def _question(request) -> dict:
    # One byte more than allowed is enough to know, so a huge one is never read.
    body = request.read(MAX_QUESTION + 1)
    if len(body) > MAX_QUESTION:
        raise Refused(413, "too_long", f"A question has at most {MAX_QUESTION} bytes.")
    try:
        asked = strict_json(body, "question")
    except NotValid as problem:
        raise Refused(400, "bad_request", str(problem)) from None
    target, port, action = (asked.get(name) for name in ("target", "port", "action"))
    right = set(asked) == {"target", "port", "action"}
    right = right and isinstance(target, str) and isinstance(action, str)
    right = right and type(port) is int and 1 <= port <= 65535
    if not right:
        raise Refused(
            400, "bad_request", "Send only target (text), port (1 to 65535) and action (text)."
        )
    return asked


@token_required(ApiToken.Permission.GUARD, "POST")
def check(request):
    asked = _question(request)
    return JsonResponse(
        services.ask(request.organization, **asked, token=request.token, request=request)
    )
