"""The audit log as hash chains: one per organization, one for the platform (ADR 0008).

Each event stores ``previous_hash`` (the hash of the event before it in its chain) and ``hash``,
the SHA-256 of its own canonical content, which includes ``previous_hash``, its position in the
chain and its time. So:

* editing an event changes its content, and its stored hash no longer matches;
* deleting an event leaves a gap in the positions, and the next event points to a hash that is
  not there; deleting the newest events leaves the chain short of its head;
* reordering events changes positions or links, and both are hashed.

The hash is computed from the values the database returns after the event is written, so the
same check gives the same answer on SQLite and PostgreSQL. The retention purge deletes the
oldest events of a chain and appends an *anchor* event that records the last deleted position and
its hash, so what remains still verifies.

A chain detects changes made by anyone who cannot rewrite every later event. Someone who can
rewrite the whole table can recompute it, so the head hash also leaves the database: it is shown
on the integrity page and written into every evidence pack, where a later change shows up.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass

from django.db import OperationalError, connection, transaction

from .models import AuditChainHead, AuditEvent

VERSION = 1
GENESIS = "0" * 64
PLATFORM = "platform"
ANCHOR = "audit.anchor"
SQLITE_ATTEMPTS = 25


def chain_for(organization_id) -> str:
    return f"org:{organization_id}" if organization_id else PLATFORM


def content(event: AuditEvent) -> dict:
    """What is hashed: everything the event says, in a canonical form."""
    return {
        "v": VERSION,
        "chain": event.chain,
        "sequence": event.sequence,
        "created_at": event.created_at.isoformat(timespec="microseconds"),
        "action": event.action,
        "actor": event.actor_ref,
        "target_type": event.target_type,
        "target_id": event.target_id,
        "ip_address": event.ip_address or "",
        "details": event.details,
        "previous_hash": event.previous_hash,
    }


def digest(event: AuditEvent) -> str:
    text = json.dumps(content(event), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def append(*, organization_id=None, actor=None, chain: str = "", **fields) -> AuditEvent:
    """Write an event at the end of its organization's chain (or of ``chain``).

    On PostgreSQL the lock on the chain's head orders concurrent writers. SQLite (development and
    the test suite) reports a concurrent writer as "locked" instead of waiting, so a write that
    is not part of a larger transaction is retried for up to a second.
    """
    chain = chain or chain_for(organization_id)
    retry = _may_retry()
    for attempt in range(SQLITE_ATTEMPTS if retry else 1):
        try:
            return _append(chain, organization_id=organization_id, actor=actor, **fields)
        except OperationalError as exc:
            if attempt == SQLITE_ATTEMPTS - 1 or not retry or "locked" not in str(exc):
                raise
            time.sleep(0.02 * (attempt + 1))
    raise AssertionError("unreachable")  # pragma: no cover


def _may_retry() -> bool:
    """Only SQLite reports concurrent writers as locked, and only an outermost write can retry."""
    return connection.vendor == "sqlite" and not connection.in_atomic_block


def _append(chain: str, *, organization_id, actor, **fields) -> AuditEvent:
    with transaction.atomic():
        head, _ = AuditChainHead.objects.select_for_update().get_or_create(
            chain=chain, defaults={"sequence": 0, "hash": GENESIS}
        )
        event = AuditEvent.objects.create(
            chain=chain,
            sequence=head.sequence + 1,
            previous_hash=head.hash,
            organization_id=organization_id,
            actor=actor,
            actor_ref=str(actor.pk) if actor is not None else "",
            **fields,
        )
        stored = AuditEvent.objects.get(pk=event.pk)  # hash what the database holds
        event.hash = digest(stored)
        AuditEvent.objects.filter(pk=event.pk).update(hash=event.hash)
        head.sequence, head.hash = event.sequence, event.hash
        head.save(update_fields=["sequence", "hash", "updated_at"])
    return event


@dataclass
class Verification:
    chain: str
    ok: bool
    events: int = 0
    first: int | None = None
    last: int | None = None
    head_hash: str = ""
    broken_at: int | None = None
    reason: str = ""
    anchor: dict | None = None

    @property
    def summary(self) -> str:
        if not self.ok:
            return f"broken at event #{self.broken_at}: {self.reason}"
        if not self.events:
            return "empty"
        span = f"#{self.first} to #{self.last}"
        return f"intact, {self.events} events ({span}), head {self.head_hash}"


def _anchor_for(chain: str, purged_through: int) -> AuditEvent | None:
    return (
        AuditEvent.objects.filter(
            chain=chain, action=ANCHOR, details__purged_through=purged_through
        )
        .order_by("-sequence")
        .first()
    )


def verify(chain: str) -> Verification:
    """Walk a chain from its oldest event and report the first place where it breaks."""
    head = AuditChainHead.objects.filter(chain=chain).first()
    report = Verification(chain=chain, ok=True)
    expected_sequence, expected_previous = None, None
    for event in AuditEvent.objects.filter(chain=chain).order_by("sequence", "pk").iterator():
        if expected_sequence is None:
            if event.sequence == 1:
                expected_previous = GENESIS
            else:
                anchor = _anchor_for(chain, event.sequence - 1)
                if anchor is None:
                    return _broken(
                        report,
                        event.sequence,
                        f"Events up to #{event.sequence - 1} were deleted without an anchor.",
                    )
                expected_previous = anchor.details.get("purged_hash", "")
                report.anchor = {"sequence": anchor.sequence, **anchor.details}
            report.first = event.sequence
        elif event.sequence != expected_sequence:
            if event.sequence > expected_sequence:
                missing = event.sequence - expected_sequence
                what = (
                    f"Event #{expected_sequence} is missing"
                    if missing == 1
                    else (f"Events #{expected_sequence} to #{event.sequence - 1} are missing")
                )
                return _broken(report, expected_sequence, f"{what}: deleted.")
            return _broken(report, event.sequence, f"Event #{event.sequence} appears twice.")
        if event.previous_hash != expected_previous:
            return _broken(
                report,
                event.sequence,
                f"Event #{event.sequence} does not follow the event before it: events were "
                "removed, inserted or reordered.",
            )
        if digest(event) != event.hash:
            return _broken(
                report, event.sequence, f"Event #{event.sequence} was changed after it was written."
            )
        report.events += 1
        report.last, report.head_hash = event.sequence, event.hash
        expected_sequence, expected_previous = event.sequence + 1, event.hash
    if head is not None and head.sequence:
        if report.last is None:
            return _broken(report, 1, "Every event of the chain was deleted.")
        if head.sequence > report.last:
            count = head.sequence - report.last
            return _broken(
                report,
                report.last + 1,
                f"The newest {'event was' if count == 1 else f'{count} events were'} deleted.",
            )
        if head.hash != report.head_hash:
            return _broken(
                report, report.last, f"Event #{report.last} does not match the chain's head."
            )
    return report


def _broken(report: Verification, sequence: int, reason: str) -> Verification:
    report.ok, report.broken_at, report.reason = False, sequence, reason
    return report


def chains() -> list[str]:
    names = set(AuditEvent.objects.values_list("chain", flat=True).distinct())
    names |= set(AuditChainHead.objects.values_list("chain", flat=True))
    return sorted(name for name in names if name)


def verify_all() -> list[Verification]:
    return [verify(chain) for chain in chains()]
