"""Who may ask over the API: a pass, checked from the start on each request (ADR 0029).

A pass never does more than a viewer. It works only while the administrator who made it can still
open the organization, so taking that person out stops their programs too. A browser session means
nothing here, and that is why these views need no CSRF token.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import timedelta
from functools import wraps

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.http import Http404, JsonResponse
from django.utils import timezone
from django.utils.crypto import constant_time_compare
from django.views.decorators.csrf import csrf_exempt

from accounts import second_step
from core import ratelimit
from core.audit import client_ip, record
from orgs.access import get_membership
from orgs.models import Membership

from .models import ApiToken

MAX_DAYS = 90
_BEARER = re.compile(r"bearer pw_([a-z0-9]{8})_([A-Za-z0-9_-]{43})", re.IGNORECASE | re.ASCII)
_PREFIX_LETTERS = "abcdefghijklmnopqrstuvwxyz0123456789"
# "Last used" on the page: written at most this often, not on every request.
_TOUCH_EVERY = timedelta(minutes=15)
_DAY = 24 * 60 * 60


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def error(status: int, code: str, message: str) -> JsonResponse:
    return JsonResponse({"error": {"code": code, "message": message}}, status=status)


def _hash(secret: str) -> str:
    # The secret is 256 random bits: nobody can try them all, so a slow hash would add nothing.
    return hashlib.sha256(secret.encode()).hexdigest()


def issue(organization, *, name, permissions, days, typed_text=False, user, request=None):
    """A new pass, and its text: the only moment when anyone can read it."""
    if organization.is_training:
        raise ValueError("a training organization has no passes")
    if not 1 <= days <= MAX_DAYS or not set(permissions) <= set(ApiToken.Permission.values):
        raise ValueError("a pass needs an end within the limit and permissions of the list")
    if ApiToken.Permission.GUARD in permissions and len(set(permissions)) > 1:
        raise ValueError("a pass that asks before touching reads nothing")
    prefix = "".join(secrets.choice(_PREFIX_LETTERS) for _ in range(8))
    secret = secrets.token_urlsafe(32)
    token = ApiToken.objects.create(
        organization=organization,
        name=name,
        permissions=sorted(permissions),
        typed_text=typed_text,
        prefix=prefix,
        key_hash=_hash(secret),
        created_by=user,
        expires_at=timezone.now() + timedelta(days=days),
    )
    record(
        "api.token_created",
        request=request,
        actor=user,
        organization=organization,
        target=token,
        token=prefix,
        permissions=token.permissions,
        typed_text=typed_text,
        expires_at=token.expires_at,
    )
    return token, f"pw_{prefix}_{secret}"


def creator_membership(token: ApiToken) -> Membership | None:
    """What the person who made it can open today, cut down to a viewer; None if nothing."""
    user = token.created_by
    if user is None or not user.is_active:
        return None
    try:
        membership = get_membership(user, token.organization.slug)
    except (Http404, PermissionDenied):
        return None
    if second_step.is_blocked(user, token.organization):
        return None
    membership.role = Membership.Role.VIEWER  # for this request only, never saved
    return membership


def _known(request) -> ApiToken:
    """The pass in the header, whatever its state. The same answer for every wrong one."""
    match = _BEARER.fullmatch(request.headers.get("Authorization", ""))
    token = (
        ApiToken.objects.select_related("organization", "created_by")
        .filter(prefix=match[1])
        .first()
        if match
        else None
    )
    # Compared in the same time whether or not there is such a pass.
    right = constant_time_compare(
        _hash(match[2] if match else ""), token.key_hash if token else "0" * 64
    )
    if token is None or not right:
        raise Refused(401, "not_known", "Send a valid pass: Authorization: Bearer pw_...")
    return token


def _check(token: ApiToken, permission: str) -> Membership:
    if token.organization.is_training:
        raise Refused(403, "training", "A training organization does not answer programs.")
    if token.revoked_at:
        raise Refused(401, "revoked", "An administrator ended this pass.")
    if token.is_expired:
        raise Refused(401, "expired", "This pass is past its last day. Ask for a new one.")
    membership = creator_membership(token)
    if membership is None:
        raise Refused(
            401, "no_owner", "Whoever made this pass can no longer open the organization."
        )
    if permission not in token.permissions:
        raise Refused(403, "not_allowed", f"This pass does not include {permission}.")
    return membership


def _note(request, token: ApiToken, action: str, **details) -> None:
    record(
        action,
        request=request,
        actor=token.created_by,
        organization=token.organization,
        target=token,
        token=token.prefix,
        **details,
    )


def _used(request, token: ApiToken) -> None:
    """In the activity record once a day for each address it comes from, not on every request."""
    if ratelimit.hit(f"api-used:{token.pk}:{client_ip(request)}", limit=1, window_seconds=_DAY):
        _note(request, token, "api.token_used")
    now = timezone.now()
    if token.last_used_at is None or now - token.last_used_at >= _TOUCH_EVERY:
        ApiToken.objects.filter(pk=token.pk).update(last_used_at=now)


def _enter(request, permission: str) -> None:
    if not settings.API_ENABLED:
        raise Refused(404, "off", "Whoever runs this platform turned the API off.")
    token = _known(request)
    if not ratelimit.hit(
        f"api:{token.pk}", limit=settings.API_REQUESTS_PER_MINUTE, window_seconds=60
    ):
        raise Refused(429, "too_many", "Too many requests. Wait a minute.")
    try:
        membership = _check(token, permission)
    except Refused as refusal:
        if ratelimit.hit(f"api-no:{token.pk}:{refusal.code}", limit=1, window_seconds=3600):
            _note(request, token, "api.token_refused", why=refusal.code, wanted=permission)
        raise
    request.token, request.membership = token, membership
    request.organization = token.organization
    _used(request, token)


def token_required(permission: str, method: str = "GET"):
    """Open a view only to a pass with ``permission``, and only for ``method``."""

    def decorator(view):
        @csrf_exempt
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if request.method != method:
                response = error(405, "method", f"Only {method} is answered here.")
                response["Allow"] = method
                return response
            try:
                _enter(request, permission)
                response = view(request, *args, **kwargs)
            except Refused as refusal:
                response = error(refusal.status, refusal.code, refusal.message)
                if refusal.status == 401:
                    response["WWW-Authenticate"] = "Bearer"
                if refusal.status == 429:
                    response["Retry-After"] = "60"
            response["Cache-Control"] = "no-store"
            return response

        # A test walks every address of the API and fails on any that lacks these marks.
        wrapper.api_permission, wrapper.api_method = permission, method
        return wrapper

    return decorator
