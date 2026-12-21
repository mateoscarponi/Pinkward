"""Follow each key found in the code until it is changed where it was made, and then cleaned."""

from __future__ import annotations

import hashlib
import hmac

from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from core.audit import record
from inventory.importers import clean_text

from . import reading
from .kinds import KINDS
from .models import FoundSecret, Repository

State = FoundSecret.State
# Separates this use of the platform's secret from every other one.
_PURPOSE = b"place of a key left in code, version 1"
# What a person can do from each state. A key is cleaned only after it was changed: taking it out
# of the code stops nobody who already copied it.
STEPS = {
    "changed": ({State.OPEN}, State.CHANGED),
    "cleaned": ({State.CHANGED}, State.CLEANED),
    "not_a_key": ({State.OPEN}, State.NOT_A_KEY),
    "reopen": ({State.CHANGED, State.CLEANED, State.NOT_A_KEY}, State.OPEN),
}


def _keys() -> list[bytes]:
    """The current key first, then the ones from before the platform's secret was changed."""
    return [
        HKDF(algorithm=SHA256(), length=32, salt=None, info=_PURPOSE).derive(secret.encode())
        for secret in (settings.SECRET_KEY, *settings.SECRET_KEY_FALLBACKS)
    ]


def _fingerprint(key: bytes, place: reading.Place) -> str:
    """Made only of where the key is. The path may hold more than it should, so it is keyed."""
    text = "\0".join((place.rule, place.raw_path, place.commit, str(place.line)))
    return hmac.new(key, text.encode(), hashlib.sha256).hexdigest()


def _seen_again(secret: FoundSecret, now) -> None:
    secret.last_seen = now
    # In an old commit it stays for ever, which is harmless once it was changed. In the files of
    # today it means that somebody wrote it again.
    if secret.state == State.CLEANED and not secret.commit:
        secret.state, secret.state_at, secret.state_by = State.CHANGED, now, None


@transaction.atomic
def add_report(organization, *, name: str, data: bytes, user, request=None) -> dict:
    """Store what a report says about one repository. The same report twice adds nothing."""
    name = clean_text(name, 80)
    if not name:
        raise ValidationError("Write which repository the report is about.")
    found = reading.read(data)
    now = timezone.now()
    repository, _ = Repository.objects.select_for_update().get_or_create(
        organization=organization, name=name, defaults={"reported_at": now}
    )
    known = {secret.fingerprint: secret for secret in repository.secrets.all()}
    keys, new, again = _keys(), {}, {}
    for place in found.places:
        prints = [_fingerprint(key, place) for key in keys]
        secret = next((known[value] for value in prints if value in known), None)
        if secret:
            secret.fingerprint = prints[0]
            _seen_again(secret, now)
            again[secret.pk] = secret
        else:
            new[prints[0]] = FoundSecret(
                repository=repository,
                fingerprint=prints[0],
                rule=place.rule,
                path=place.path,
                line=place.line,
                commit=place.commit[:10],
                committed_on=place.day,
                first_seen=now,
                last_seen=now,
            )
    FoundSecret.objects.bulk_create(new.values())
    fields = ["fingerprint", "last_seen", "state", "state_at", "state_by"]
    FoundSecret.objects.bulk_update(again.values(), fields, batch_size=500)
    repository.reported_at, repository.reported_by = now, user
    repository.save()
    record(
        "reposecrets.report_read",
        request=request,
        actor=user,
        organization=organization,
        target=repository,
        new=len(new),
        seen_again=len(again),
        unreadable=found.unreadable,
        redacted=found.redacted,
    )
    return {
        "repository": repository,
        "new": len(new),
        "unreadable": found.unreadable,
        "redacted": found.redacted,
    }


@transaction.atomic
def move(secret: FoundSecret, step: str, *, user, request=None) -> None:
    allowed, state = STEPS.get(step, (frozenset(), None))
    if secret.state not in allowed:
        raise ValidationError(
            "First change the key where it was made. Only then does taking it out of the code help."
            if step == "cleaned"
            else "That step does not apply to this key now. Reload the page."
        )
    secret.state, secret.state_by, secret.state_at = state, user, timezone.now()
    if state == State.CHANGED:
        secret.changed_on = timezone.localdate()
    elif state in (State.OPEN, State.NOT_A_KEY):
        secret.changed_on = None
    secret.save(update_fields=["state", "state_by", "state_at", "changed_on"])
    record(
        f"reposecrets.{step}",
        request=request,
        actor=user,
        organization=secret.repository.organization,
        target=secret,
    )


def overview(organization) -> dict:
    """What to change now, by kind of key, then what is only left to clean, then the rest."""
    secrets = list(
        FoundSecret.objects.filter(repository__organization=organization).select_related(
            "repository"
        )
    )
    states = {state: [s for s in secrets if s.state == state] for state in State}
    to_change = [
        (kind, [secret for secret in states[State.OPEN] if secret.kind is kind]) for kind in KINDS
    ]
    return {
        "repositories": Repository.objects.filter(organization=organization),
        "to_change": [(kind, items) for kind, items in to_change if items],
        "open": len(states[State.OPEN]),
        "changed": states[State.CHANGED],
        "settled": states[State.CLEANED] + states[State.NOT_A_KEY],
    }
