"""Whether another program may touch a system, by the rules of the egress guard (ADR 0030).

It answers. It never connects, and it stops nobody who does not ask.
"""

from __future__ import annotations

import uuid
from datetime import UTC, timedelta

from django.core.exceptions import ValidationError
from django.db.models import Q
from django.utils import timezone

from core import signatures
from core.audit import record
from inventory.models import Asset
from receipts import check_receipt
from validation import egress
from validation.engine import _asset_is_protected, port_plan

from . import check_scope
from .check_scope import ACTIONS, HIGHEST, No, is_listed, read_target
from .models import NeverTouch

MAX_FILE_DAYS = 14
# A name with more addresses than this is not one system.
MAX_ADDRESSES = 8
AGAIN = "This answer is for one connection, now. Ask again before the next one."
_STOPPED = "Testing is stopped: the emergency stop is on, or this platform has tests turned off."
PLAIN = {
    egress.NOT_AN_ADDRESS: "Give only an address or a name.",
    egress.NOT_PUBLIC: "This is not an address of the internet.",
    egress.OUTSIDE: "The organization did not prove this is its own, or its signed rules do not "
    "allow this action there.",
    egress.BROKEN_RULES: "The rules were changed after someone signed them. They allow nothing "
    "until an administrator signs again.",
    egress.CLOSED: "It is outside the hours the organization signed.",
    egress.PROTECTED_REFUSAL: "This may be equipment that moves things or keeps people safe, and "
    "nobody wrote down a time when it can be tested.",
    egress.TOO_FAST: "Too many connections this minute. Wait and ask again.",
}


def never_entries(organization) -> list[str]:
    row = NeverTouch.objects.filter(organization=organization).first()
    return row.entries if row else []


def _protected(organization, address: str, name: str, port: int) -> bool:
    """Broader than for our own tests, which know the system behind each port: one protected
    system at an address protects the whole address."""
    if port_plan().get(port, False):
        return True
    here = Q(ip=address) | (Q(hostname=name) | Q(identifier=name) if name else Q())
    return any(map(_asset_is_protected, Asset.objects.filter(here, organization=organization)))


def _addresses(decider: egress.Decider, target) -> tuple[str, list[str]]:
    """The name, if any, and every address the program could end up at."""
    if not isinstance(target, str):
        return "", [str(target)]
    # A name of others is never looked up: the question itself could carry data out of here.
    if not any(scope.contains_hostname(target) for scope in decider._active_scopes()):
        raise No(
            "The organization did not prove this name is its own. If the address is its own, "
            "ask with the address."
        )
    found = decider.resolver(target)
    if not found:
        raise No("This name has no address now.")
    if len(found) > MAX_ADDRESSES:
        raise No("This name has too many addresses to answer for all of them.")
    return target, found


def _decide(organization, target: str, port: int, action: str, resolver, now) -> dict:
    if action not in ACTIONS:
        raise No(f"Only these are ever allowed: {', '.join(ACTIONS)}.")
    asked, never = read_target(target), never_entries(organization)
    refused = No("The organization said never to touch this.")
    if is_listed(asked, never):
        raise refused
    decider = egress.Decider(organization, resolver=resolver, now=now)
    if decider.stopped():
        raise No(_STOPPED)
    name, addresses = _addresses(decider, asked)
    if any(is_listed(read_target(address), never) for address in addresses):
        raise refused
    # The answer is about these addresses, so all the rules see the same ones.
    decider.resolver = lambda _name: addresses
    for address in addresses:
        try:
            grant = decider.decide(
                address,
                port,
                level=ACTIONS[action],
                action=action,
                hostname=name,
                protected=_protected(organization, address, name, port),
            )
        except egress.TestingStopped:
            raise No(_STOPPED) from None
        except egress.EgressDenied as refusal:
            raise No(PLAIN[str(refusal)]) from None
    return {"addresses": addresses, "scope": grant.scope.value}


def ask(
    organization, *, target, port, action, token, request=None, resolver=egress.resolve, now=None
) -> dict:
    """Yes or no, with the reason, written in the activity record before anyone gets it."""
    try:
        found = _decide(organization, target, port, action, resolver, now)
        allowed, reason = True, f"Inside {found['scope']}, by its signed rules."
    except No as refusal:
        found, allowed, reason = {"addresses": [], "scope": None}, False, str(refusal)
    record(
        "gate.checked",
        request=request,
        actor=token.created_by,
        organization=organization,
        target=token,
        token=token.prefix,
        asked=ascii(target)[1:-1][:253],
        port=port,
        wanted=action if action in ACTIONS else "not in the list",
        allowed=allowed,
        why=reason,
    )
    return {"allowed": allowed, "reason": reason, **found, "again": AGAIN if allowed else ""}


# --- The signed file ----------------------------------------------------------------------------


def rules_now(organization) -> list[dict]:
    """Each proven scope and how far another program may go there now."""
    rows = []
    for scope in organization.scopes.active().select_related("testing_policy"):
        policy = getattr(scope, "testing_policy", None)
        level = min(policy.effective_level(), HIGHEST) if policy else 0
        rows.append(
            {
                "scope": scope,
                "policy": policy,
                "level": level,
                "actions": [name for name, needed in ACTIONS.items() if needed <= level],
            }
        )
    return rows


def _moment(value) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def _hours(policy) -> list[str] | None:
    if policy.window_start is None or policy.window_end is None:
        return None
    return [f"{policy.window_start:%H:%M:%S}", f"{policy.window_end:%H:%M:%S}"]


def _never_in_file(organization) -> list[str]:
    """The person's list and the protected systems, together: the file goes to other programs, so
    it does not say which are which."""
    never = set(never_entries(organization))
    for asset in Asset.objects.filter(organization=organization):
        if _asset_is_protected(asset):
            never |= {text.lower() for text in (asset.ip, asset.hostname) if text}
    return sorted(never)


def make_file(organization, *, days: int, user, request=None) -> str:
    """The rules of today, signed, for a program that cannot ask. Nothing of it is kept here."""
    if organization.is_training:
        raise ValidationError("This is a training organization: its rules are not real.")
    if not 1 <= days <= MAX_FILE_DAYS:
        raise ValidationError(f"Choose from 1 to {MAX_FILE_DAYS} days.")
    if egress.Decider(organization).stopped():
        raise ValidationError(_STOPPED)
    rows = [row for row in rules_now(organization) if row["level"] > 0]
    if not rows:
        raise ValidationError("Sign the rules of a scope first, on the page Safe tests.")
    now = timezone.now()
    end = now + timedelta(days=days)
    said = {
        "format": check_scope.FORMAT,
        "id": str(uuid.uuid4()),
        "organization": organization.name,
        "from": _moment(now),
        "until": _moment(end),
        "scopes": [
            {
                "kind": str(row["scope"].kind),
                "value": row["scope"].value,
                "level": int(row["level"]),
                "until": _moment(min(end, row["scope"].verified_until)),
                "hours": _hours(row["policy"]),
                "per_minute": row["policy"].max_probes_per_minute,
            }
            for row in rows
        ],
        "never": _never_in_file(organization),
        "never_ports": [port for port, protected in port_plan().items() if protected],
        "limits": [
            "It cannot be taken back before its last day, and it does not know about the "
            "emergency stop.",
            "It stops nobody: it only answers a program that asks.",
        ],
    }
    text = signatures.envelope(check_scope.PAYLOAD_TYPE, said)
    if len(text) > check_receipt.MAX_BYTES:
        raise ValidationError("There are too many scopes and systems for one file.")
    record(
        "gate.file_made",
        request=request,
        actor=user,
        organization=organization,
        file=said["id"],
        until=said["until"],
        scopes=[scope["value"] for scope in said["scopes"]],
    )
    return text
