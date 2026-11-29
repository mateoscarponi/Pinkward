"""Owners hear about a verification that is about to lapse, and every lapse is audited."""

from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from scopes import verification
from scopes.models import OwnershipProof, Scope

pytestmark = pytest.mark.django_db
Method = OwnershipProof.Method
Status = OwnershipProof.Status


def _scope(org, value="example.org"):
    return Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value=value)


def _proof(scope, user, *, method, valid_for_days, last_error="", status=Status.VERIFIED):
    now = timezone.now()
    proof = OwnershipProof.objects.create(
        scope=scope,
        method=method,
        status=status,
        requested_by=user,
        challenge_expires_at=now,
        verified_at=now - timedelta(days=80),
        valid_until=now + timedelta(days=valid_for_days),
        last_error=last_error,
    )
    scope.refresh_verification()
    return proof


def test_an_attestation_ending_soon_needs_renewal(member):
    user, org, _ = member()
    scope = _scope(org)
    _proof(scope, user, method=Method.ATTESTATION, valid_for_days=10)
    alert = scope.verification_alert()
    assert alert["state"] == "lapsing"
    assert scope.is_active


def test_an_attestation_with_time_left_raises_nothing(member):
    user, org, _ = member()
    scope = _scope(org)
    _proof(scope, user, method=Method.ATTESTATION, valid_for_days=200)
    assert scope.verification_alert() is None


def test_an_automated_proof_warns_only_once_its_recheck_failed(member):
    user, org, _ = member()
    scope = _scope(org)
    proof = _proof(scope, user, method=Method.DNS_TXT, valid_for_days=3)
    assert scope.verification_alert() is None  # the daily re-check will renew it

    proof.last_error = "TXT record not found"
    proof.save()
    assert scope.verification_alert()["state"] == "lapsing"


def test_a_scope_never_verified_raises_nothing(member):
    _, org, _ = member()
    assert _scope(org).verification_alert() is None


def test_every_lapse_is_audited_and_flagged(client, member):
    user, org, _ = member()
    scope = _scope(org)
    _proof(scope, user, method=Method.DNS_TXT, valid_for_days=-1, last_error="TXT record not found")

    stats = verification.refresh_due_proofs()

    assert stats["expired"] == 1
    scope.refresh_from_db()
    assert not scope.is_active
    event = AuditEvent.objects.get(action="scope.proof_expired")
    assert event.organization == org
    assert event.details["scope_still_verified"] is False
    assert scope.verification_alert()["state"] == "lapsed"

    client.force_login(user)
    listing = client.get(reverse("scopes:list", args=[org.slug])).content.decode()
    assert "Lapsed" in listing
    detail = client.get(reverse("scopes:detail", args=[org.slug, scope.pk])).content.decode()
    assert "Verification lapsed on" in detail
    assert "Start one below." in detail


def test_the_detail_page_says_what_to_do_before_the_lapse(client, member):
    user, org, _ = member()
    scope = _scope(org)
    _proof(scope, user, method=Method.DNS_TXT, valid_for_days=3, last_error="TXT record not found")

    client.force_login(user)
    listing = client.get(reverse("scopes:list", args=[org.slug])).content.decode()
    assert "Renewal needed" in listing
    detail = client.get(reverse("scopes:detail", args=[org.slug, scope.pk])).content.decode()
    assert "automatic re-check of the DNS TXT record failed" in detail
    assert "data are hidden and nothing new is collected or tested" in detail
