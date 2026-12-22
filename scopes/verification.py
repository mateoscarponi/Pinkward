"""Ownership proofs: issuing challenges, checking them and recording attestations.

The idea follows ACME-style identifier validation: the platform issues a random, expiring
challenge and the claimant proves control by publishing it where only the controller of the
identifier can (DNS, reverse DNS or the HTTPS origin). See ADR 0001.
"""

from __future__ import annotations

import ipaddress
from datetime import timedelta
from typing import NamedTuple

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from core import netsafe, ratelimit
from core.audit import record

from .models import OwnershipProof, Scope
from .resolvers import QUORUM, observe_addresses, observe_txt

CHALLENGE_LABEL = "_exposure-ownership"
TXT_PREFIX = "exposure-ownership="
WELL_KNOWN_PATH = "/.well-known/exposure-ownership/{challenge_id}"

# Self-service reverse-DNS proofs are limited to ranges whose reverse zones a holder controls.
REVERSE_DNS_PREFIX = {4: (20, 32), 6: (48, 128)}


# How long a verified scope survives a failed re-check: a few days when the answer was "no", in
# case someone deleted the record by mistake, and longer when nothing answered.
GRACE = timedelta(days=3)
GRACE_UNREACHABLE = timedelta(days=14)
RECHECK_EVERY = timedelta(hours=20)  # the task runs every six hours: once a day
# Reading a whole block's registry and reverse names is heavier: once a week.
RECHECK_REGISTRY_EVERY = timedelta(days=6, hours=20)


class CheckResult(NamedTuple):
    ok: bool
    detail: str
    reached: bool = True  # False when nobody answered, which says nothing about the owner
    evidence: dict = {}


def methods_for(scope: Scope) -> list[str]:
    """Proof methods available for a scope."""
    if scope.kind == Scope.Kind.DOMAIN:
        return [
            OwnershipProof.Method.DNS_TXT,
            OwnershipProof.Method.HTTPS_FILE,
            OwnershipProof.Method.ATTESTATION,
        ]
    methods = []
    network = scope.network()
    low, high = REVERSE_DNS_PREFIX[network.version]
    if low <= network.prefixlen <= high:
        methods.append(OwnershipProof.Method.REVERSE_DNS_TXT)
        methods.append(OwnershipProof.Method.REGISTRY_RDNS)
    methods.append(OwnershipProof.Method.ATTESTATION)
    return methods


def expected_txt(proof: OwnershipProof) -> str:
    return TXT_PREFIX + proof.token


def dns_txt_name(scope: Scope) -> str:
    return f"{CHALLENGE_LABEL}.{scope.value}"


def https_path(proof: OwnershipProof) -> str:
    return WELL_KNOWN_PATH.format(challenge_id=proof.challenge_id)


def reverse_dns_names(network) -> list[str]:
    """Reverse-DNS names where the challenge must be published, one per /24 for IPv4 /20-/24."""
    low, high = REVERSE_DNS_PREFIX[network.version]
    if not low <= network.prefixlen <= high:
        raise ValidationError(
            f"Reverse-DNS proofs need a prefix between /{low} and /{high}; use an attestation."
        )
    if network.version == 4 and network.prefixlen < 24:
        return [subnet.network_address.reverse_pointer for subnet in network.subnets(new_prefix=24)]
    return [network.network_address.reverse_pointer]


def _check_dns_txt(proof: OwnershipProof) -> CheckResult:
    name = dns_txt_name(proof.scope)
    seen = observe_txt(name)
    evidence = seen.as_evidence()
    if seen.alias and not proof.scope.contains_hostname(seen.alias):
        # An alias hands the answer to another zone: its owner would be proving your domain.
        return CheckResult(
            False,
            f"{name} is an alias of {seen.alias[:80]}. Publish the TXT record there directly.",
            evidence=evidence,
        )
    if expected_txt(proof) in seen.records:
        return CheckResult(True, f"TXT record found at {name}.", evidence=evidence)
    return CheckResult(
        False,
        seen.problem or f"No matching TXT record at {name} yet.",
        reached=seen.answered > 0,
        evidence=evidence,
    )


USE_DNS = "Prove this domain with the DNS record instead."


def _check_https_file(proof: OwnershipProof) -> CheckResult:
    """The file is fetched from an address that every resolver gives for the domain.

    Read from this computer's resolver alone, whoever poisons that one resolver could send the
    fetch to a server of their own and "prove" a domain that is not theirs: the same weakness the
    DNS record had before several resolvers were asked (``scopes/resolvers.py``).
    """
    host = proof.scope.value
    seen = observe_addresses(host)
    evidence = seen.as_evidence()
    if seen.answered < min(QUORUM, seen.asked) or not seen.answered:
        return CheckResult(
            False,
            seen.problem or f"Too few DNS resolvers answered for {host}.",
            reached=seen.answered > 0,
            evidence=evidence,
        )
    if seen.alias and not proof.scope.contains_hostname(seen.alias):
        # The file would be served by somebody else's server: they would be proving your domain.
        return CheckResult(
            False, f"{host} is an alias of {seen.alias[:80]}. {USE_DNS}", evidence=evidence
        )
    if not seen.records:
        return CheckResult(
            False,
            f"The DNS resolvers give no address in common for {host}. {USE_DNS}",
            evidence=evidence,
        )
    # IPv4 first: not every server that runs this can reach IPv6.
    address = sorted(seen.records, key=lambda value: (":" in value, value))[0]
    evidence = {**evidence, "address": address}
    try:
        result = netsafe.https_get(host, https_path(proof), max_bytes=4096, address=address)
    except netsafe.UnsafeDestinationError:
        return CheckResult(False, f"{host} resolves to a non-public address.", evidence=evidence)
    except netsafe.FetchError:
        return CheckResult(
            False,
            f"Could not fetch the challenge file from {host}.",
            reached=False,
            evidence=evidence,
        )
    if result.status != 200:
        return CheckResult(
            False, f"The challenge URL returned HTTP {result.status}.", evidence=evidence
        )
    if result.body.decode("utf-8", errors="replace").strip() == proof.token:
        return CheckResult(True, f"Challenge file served by {host}.", evidence=evidence)
    return CheckResult(
        False, "The challenge file does not contain the expected token.", evidence=evidence
    )


def _check_reverse_dns(proof: OwnershipProof) -> CheckResult:
    names = reverse_dns_names(ipaddress.ip_network(proof.scope.value))
    # Aliases are expected here: that is how the reverse zone of a small block is delegated.
    seen = {name: observe_txt(name) for name in names}
    missing = [name for name in names if expected_txt(proof) not in seen[name].records]
    evidence = seen[names[0]].as_evidence()
    if not missing:
        return CheckResult(
            True, f"TXT record found on {len(names)} reverse-DNS name(s).", evidence=evidence
        )
    return CheckResult(
        False,
        f"Missing TXT record at {missing[0]} ({len(missing)} missing).",
        reached=any(item.answered for item in seen.values()),
        evidence=evidence,
    )


def _check_registry_rdns(proof: OwnershipProof) -> CheckResult:
    """Nothing to publish: the registry must name the organization and reverse DNS must point to
    its verified domains, and nowhere else (ADR 0011)."""
    from networks.services import check_ownership, failed_condition

    result = check_ownership(proof.scope.organization, proof.scope.value)
    if result["ok"]:
        return CheckResult(True, "The registry names you and reverse DNS points to your domains.")
    return CheckResult(False, failed_condition(result))


_CHECKS = {
    OwnershipProof.Method.DNS_TXT: _check_dns_txt,
    OwnershipProof.Method.HTTPS_FILE: _check_https_file,
    OwnershipProof.Method.REVERSE_DNS_TXT: _check_reverse_dns,
    OwnershipProof.Method.REGISTRY_RDNS: _check_registry_rdns,
}


def start_proof(
    scope: Scope, method: str, *, requested_by, note: str = "", request=None
) -> OwnershipProof:
    if method not in methods_for(scope):
        raise ValidationError("This proof method is not available for this scope.")
    proof = OwnershipProof.objects.create(
        scope=scope,
        method=method,
        requested_by=requested_by,
        request_note=note.strip()[:2000],
        challenge_expires_at=timezone.now() + timedelta(days=settings.OWNERSHIP_CHALLENGE_TTL_DAYS),
    )
    record(
        "scope.proof_started",
        request=request,
        organization=scope.organization,
        target=proof,
        method=method,
        scope=scope.value,
    )
    return proof


def check_proof(proof: OwnershipProof, *, request=None) -> CheckResult:
    """Run the automated check for *proof* and update its state."""
    if not proof.is_automated:
        raise ValidationError("Attestations are not checked automatically.")
    if proof.status not in {OwnershipProof.Status.PENDING, OwnershipProof.Status.VERIFIED}:
        raise ValidationError("Only pending or verified proofs can be checked.")
    if not ratelimit.hit(
        f"proof-check:{proof.pk}", limit=settings.OWNERSHIP_CHECKS_PER_HOUR, window_seconds=3600
    ):
        return CheckResult(False, "Too many checks for this proof; try again later.")

    now = timezone.now()
    if proof.status == OwnershipProof.Status.PENDING and proof.challenge_expires_at <= now:
        proof.status = OwnershipProof.Status.EXPIRED
        proof.last_error = "The challenge expired before it was published."
        proof.save(update_fields=["status", "last_error"])
        return CheckResult(False, proof.last_error)

    result = _CHECKS[proof.method](proof)
    with transaction.atomic():
        proof.attempts += 1
        proof.last_checked_at = now
        proof.last_error = "" if result.ok else result.detail[:255]
        if result.ok:
            proof.status = OwnershipProof.Status.VERIFIED
            proof.verified_at = proof.verified_at or now
            proof.valid_until = now + timedelta(days=settings.OWNERSHIP_PROOF_TTL_DAYS)
            proof.evidence = result.evidence
        elif proof.status == OwnershipProof.Status.VERIFIED and proof.valid_until:
            # A domain that changed hands must not stay testable: the proof ends soon unless a
            # later check finds it again.
            grace = GRACE if result.reached else GRACE_UNREACHABLE
            proof.valid_until = min(proof.valid_until, now + grace)
        proof.save()
        proof.scope.refresh_verification()
    record(
        "scope.proof_checked",
        request=request,
        organization=proof.scope.organization,
        target=proof,
        ok=result.ok,
        method=proof.method,
        **result.evidence,
    )
    return result


def attest(proof: OwnershipProof, *, attester, justification: str, request=None) -> None:
    """Record a staff attestation. The attester must be staff and not the requester."""
    if proof.method != OwnershipProof.Method.ATTESTATION:
        raise ValidationError("Only attestation requests can be attested.")
    if proof.status != OwnershipProof.Status.PENDING:
        raise ValidationError("This request is no longer pending.")
    if not (attester.is_active and attester.is_staff):
        raise PermissionDenied
    if proof.requested_by_id == attester.pk:
        raise PermissionDenied("The person who requested a scope cannot attest it.")
    justification = justification.strip()
    if len(justification) < 20:
        raise ValidationError("Explain how ownership was confirmed (at least 20 characters).")
    now = timezone.now()
    with transaction.atomic():
        proof.status = OwnershipProof.Status.VERIFIED
        proof.attested_by = attester
        proof.justification = justification
        proof.verified_at = now
        proof.valid_until = now + timedelta(days=settings.ATTESTATION_TTL_DAYS)
        proof.save()
        proof.scope.refresh_verification()
    record(
        "scope.attested",
        request=request,
        actor=attester,
        organization=proof.scope.organization,
        target=proof,
        scope=proof.scope.value,
    )


def reject_attestation(proof: OwnershipProof, *, reviewer, reason: str, request=None) -> None:
    if not (reviewer.is_active and reviewer.is_staff):
        raise PermissionDenied
    if proof.method != OwnershipProof.Method.ATTESTATION:
        raise ValidationError("Only attestation requests can be rejected here.")
    if proof.status != OwnershipProof.Status.PENDING:
        raise ValidationError("This request is no longer pending.")
    proof.status = OwnershipProof.Status.REJECTED
    proof.attested_by = reviewer
    proof.justification = reason.strip()[:2000]
    proof.save()
    record(
        "scope.attestation_rejected",
        request=request,
        actor=reviewer,
        organization=proof.scope.organization,
        target=proof,
    )


def revoke(proof: OwnershipProof, *, actor, request=None) -> None:
    proof.status = OwnershipProof.Status.REVOKED
    proof.save(update_fields=["status"])
    proof.scope.refresh_verification()
    record(
        "scope.proof_revoked", request=request, actor=actor, organization=proof.scope.organization
    )


def refresh_due_proofs() -> dict[str, int]:
    """Re-check every automated proof once a day (once a week for the registry method), and mark
    the ones that ended as expired."""
    now = timezone.now()
    soon = now + timedelta(days=settings.OWNERSHIP_RECHECK_DAYS_BEFORE_EXPIRY)
    stats = {"rechecked": 0, "renewed": 0, "expired": 0}
    due = OwnershipProof.objects.filter(
        status=OwnershipProof.Status.VERIFIED,
        method__in=OwnershipProof.AUTOMATED_METHODS,
        valid_until__gt=now,
        scope__organization__is_training=False,
    ).filter(
        Q(last_checked_at=None)
        | Q(last_checked_at__lte=now - RECHECK_REGISTRY_EVERY)
        | (
            Q(last_checked_at__lte=now - RECHECK_EVERY)
            & (~Q(method=OwnershipProof.Method.REGISTRY_RDNS) | Q(valid_until__lte=soon))
        )
    )
    for proof in due.select_related("scope__organization"):
        stats["rechecked"] += 1
        if check_proof(proof).ok:
            stats["renewed"] += 1
    lapsed = OwnershipProof.objects.filter(
        status=OwnershipProof.Status.VERIFIED, valid_until__lte=now
    ).select_related("scope__organization")
    for proof in lapsed:
        proof.status = OwnershipProof.Status.EXPIRED
        proof.save(update_fields=["status"])
        proof.scope.refresh_verification()
        # Losing a proof can lift the scope lock: it belongs in the audit trail.
        record(
            "scope.proof_expired",
            organization=proof.scope.organization,
            target=proof,
            method=proof.method,
            scope_still_verified=proof.scope.is_active,
        )
        stats["expired"] += 1
    return stats
