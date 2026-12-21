"""Making a receipt, and saying whether it still stands (ADR 0025).

A receipt never trusts the finding's own row, which anyone with the database could edit. What it
says about the test comes from the activity record and from the list of connections of that test,
and only if both are still as they were written.
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC
from typing import NamedTuple

from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.utils import timezone

from core import audit_chain, signatures
from core.audit import record
from core.models import AuditEvent
from knowledge.registry import definition
from remediation.models import Finding, Fix
from scopes.models import OwnershipProof
from validation import connections
from validation.engine import RetestResult
from validation.models import Level, Probe, TestRun

from . import check_receipt
from .models import Receipt

LIMITS = [
    "It is true for the day of the test. The problem can come back the day after, so look at the "
    "date and ask the organization for a new receipt when it is old.",
    "It is about this problem on this system only. It says nothing about anything else.",
    "It is not a guarantee, a grade or an audit. The organization runs the platform that did the "
    "test, or chose who runs it.",
    "The test looks from one place on the internet. A firewall that stops only that place would "
    "look the same as a fix.",
]
CONTROL = {
    "dns_txt": "The organization proved it with a record in the domain's DNS.",
    "https_file": "The organization proved it with a file on its web site.",
    "reverse_dns_txt": "The organization proved it with a record in the network's reverse DNS.",
    "registry_rdns": "The public registry and the network's reverse DNS both name the "
    "organization.",
    "attestation": "A person who runs the platform confirmed it. No test did.",
}
TEST_AGAIN = "Test it again, then make the receipt."


class Proof(NamedTuple):
    """The test that saw the problem gone, taken from the activity record."""

    run: TestRun
    event: AuditEvent
    how: str
    fix: Fix


def _last_word(finding: Finding) -> AuditEvent | None:
    """The newest event that decided whether the problem is there."""
    events = AuditEvent.objects.filter(
        chain=audit_chain.chain_for(finding.organization_id),
        action__in=["finding.retested", "finding.reopened"],
        target_type=finding._meta.label_lower,
        target_id=str(finding.pk),
        created_at__gte=finding.opened_at or finding.first_seen,
    ).order_by("-sequence")
    unclear = f"{RetestResult.INCONCLUSIVE.label}."
    return next((e for e in events if e.details.get("result") != unclear), None)


def _how(run: TestRun, asset) -> str:
    """What the test saw, from its own list of connections. Empty if they do not show a fix."""
    asked = run.probes.filter(ip=asset.ip).exclude(outcome=Probe.Outcome.DENIED)
    own = asked.filter(port=asset.port)
    port = own.filter(action="tcp").order_by("-pk").first()
    if port is None:
        return ""
    if port.outcome == Probe.Outcome.CLOSED:
        return "The port refused the connection."
    if port.outcome == Probe.Outcome.FILTERED:
        answered = asked.exclude(port=asset.port).filter(
            action="tcp", outcome__in=[Probe.Outcome.OPEN, Probe.Outcome.CLOSED]
        )
        if answered.exists():
            return "The port gave no answer, while another port of the same address did."
        return ""
    if port.outcome == Probe.Outcome.OPEN and own.filter(level__gte=Level.NON_INTRUSIVE).exists():
        return (
            "The service still answers, and the checks that look for this problem no longer "
            "find it. They only read; they change nothing."
        )
    return ""


def proof_for(finding: Finding) -> Proof:
    """The test behind "Verified fixed", or a ``ValidationError`` that says what is missing."""
    fix = finding.fixes.filter(came_back_at__isnull=True).first()
    if finding.status != Finding.Status.RESOLVED or not finding.verified_fixed_at or fix is None:
        raise ValidationError(
            "Only a problem that a test found fixed can have a receipt. This one is not there yet."
        )
    if finding.asset.transport != "tcp":
        raise ValidationError("Our tests only see TCP services, so this one cannot have a receipt.")
    event = _last_word(finding)
    if event is None or event.details.get("result") != f"{RetestResult.FIXED.label}.":
        raise ValidationError(
            f"No test of this platform is in the activity record for this fix. {TEST_AGAIN}"
        )
    run = TestRun.objects.filter(
        pk=event.details.get("run"),
        organization=finding.organization,
        finding=finding,
        kind=TestRun.Kind.RETEST,
        status=TestRun.Status.COMPLETED,
    ).first()
    if run is None or event.details.get("problem") != finding.fingerprint_id:
        raise ValidationError(f"The record of that test is not complete. {TEST_AGAIN}")
    state = connections.check(run)
    if state is not connections.State.INTACT:
        raise ValidationError(f"{state.label} {TEST_AGAIN}")
    how = _how(run, finding.asset)
    if not how:
        raise ValidationError(f"The connections of that test do not show the fix. {TEST_AGAIN}")
    return Proof(run, event, how, fix)


def _time(value) -> str:
    return f"{value.astimezone(UTC):%Y-%m-%d %H:%M} UTC"


def _control(scope) -> dict[str, str]:
    """How the organization showed that the system is its own: by a test, or by someone's word."""
    now = timezone.now()
    proof = (
        scope.proofs.filter(status=OwnershipProof.Status.VERIFIED, valid_until__gt=now)
        .order_by("-valid_until")
        .first()
        if scope
        else None
    )
    if proof is None:
        return {"tested": "", "declared": "There is no current proof of it."}
    text = CONTROL[proof.method]
    return {
        "tested": text if proof.is_automated else "",
        "declared": "" if proof.is_automated else text,
    }


def content(finding: Finding, proof: Proof, *, reference, show_system: bool, now) -> dict:
    """Everything the receipt says. It leaves out who did it, and any address unless chosen.

    ``record`` is the hash of the event in the activity record: it covers the hash before it, so
    nobody can guess what is behind it. The fingerprint of the connections is not here on purpose:
    with the date in hand, trying every address until one matches would reveal the hidden one.
    """
    asset, control = finding.asset, _control(finding.asset.scope)
    problem = definition(finding.fingerprint_id)
    return {
        "format": check_receipt.FORMAT,
        "id": str(reference),
        "made_at": _time(now),
        "training": finding.organization.is_training,
        "system": {
            "shown": show_system,
            "address": asset.ip if show_system else "",
            "name": asset.hostname if show_system else "",
        },
        "tested": {
            "problem": problem.name if problem else finding.fingerprint_id,
            "problem_id": finding.fingerprint_id,
            "service": f"Port {asset.port}, {asset.transport.upper()}",
            "at": _time(proof.run.finished_at),
            "result": "The problem was gone.",
            "how": proof.how,
            "level": proof.run.level,
            "tested_from": "The Pinkward platform that signed this receipt.",
            "control": control["tested"],
            "record": proof.event.hash,
        },
        "declared": {
            "organization": finding.organization.name,
            "control": control["declared"],
            "intrusion": finding.triage.get("label", ""),
        },
        "limits": LIMITS,
    }


def _envelope(said: dict) -> str:
    payload = signatures.canonical(said)
    keyid, signature = signatures.sign(check_receipt.PAYLOAD_TYPE, payload)
    return json.dumps(
        {
            "payloadType": check_receipt.PAYLOAD_TYPE,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [
                {"keyid": keyid, "sig": base64.b64encode(signature).decode("ascii")},
            ],
        },
        indent=2,
    )


@transaction.atomic
def make(finding: Finding, *, user, show_system=False, request=None) -> Receipt:
    # Locked, so that the problem cannot come back between the check and the signature.
    finding = Finding.objects.select_for_update().get(pk=finding.pk)
    proof = proof_for(finding)
    chain = audit_chain.verify(audit_chain.chain_for(finding.organization_id))
    if not chain.ok:
        raise ValidationError(
            "The activity record was changed, so nothing it says can be signed. See the activity "
            "record page."
        )
    now, reference = timezone.now(), uuid.uuid4()
    said = content(finding, proof, reference=reference, show_system=show_system, now=now)
    receipt = Receipt.objects.create(
        organization=finding.organization,
        finding=finding,
        fix=proof.fix,
        reference=reference,
        envelope=_envelope(said),
        shows_system=show_system,
        made_by=user,
        made_at=now,
    )
    record(
        "receipt.made",
        request=request,
        actor=user,
        organization=finding.organization,
        target=receipt,
        finding=finding.pk,
        shows_system=show_system,
    )
    return receipt


# --- Whether it still stands ----------------------------------------------------------------------


class Standing(models.TextChoices):
    HOLDS = "holds", "Still fixed, as far as we know"
    CAME_BACK = "came_back", "Do not use: the problem came back"
    UNKNOWN = "unknown", "Not known: the problem is no longer in our records"
    BROKEN = "broken", "Do not use: the signature is not valid"


def public_keys() -> dict:
    return {"keys": signatures.published()}


def check(data: bytes) -> dict:
    """What a receipt says, checked with this platform's keys. Raises ``NotValid``."""
    keys = json.dumps(public_keys()).encode()
    return check_receipt.check(data, check_receipt.read_keys(keys))


def read(receipt: Receipt) -> tuple[Standing, dict | None, str]:
    """How it stands today, what it says, and why if it cannot be used."""
    try:
        said = check(receipt.envelope.encode())
    except check_receipt.NotValid as problem:
        return Standing.BROKEN, None, str(problem)
    if said["id"] != str(receipt.reference):
        return Standing.BROKEN, None, "The file kept here is of another receipt."
    if receipt.fix is None:
        return Standing.UNKNOWN, said, ""
    if receipt.fix.came_back_at:
        return Standing.CAME_BACK, said, ""
    return Standing.HOLDS, said, ""
