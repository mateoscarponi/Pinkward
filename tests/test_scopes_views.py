import pytest
from django.urls import reverse

from core.models import AuditEvent
from orgs.models import Membership
from scopes import verification
from scopes.models import OwnershipProof, Scope
from scopes.resolvers import Observed

pytestmark = pytest.mark.django_db


def test_viewers_can_list_but_not_create(client, member):
    user, org, _ = member(role=Membership.Role.VIEWER)
    client.force_login(user)
    response = client.get(reverse("scopes:list", args=[org.slug]))
    assert response.status_code == 200
    assert b"Add a scope" not in response.content
    response = client.post(
        reverse("scopes:create", args=[org.slug]), {"kind": "domain", "value": "example.org"}
    )
    assert response.status_code == 403
    assert not Scope.objects.exists()


def test_admin_creates_a_scope(client, member):
    user, org, _ = member()
    client.force_login(user)
    response = client.post(
        reverse("scopes:create", args=[org.slug]),
        {"kind": "cidr", "value": "203.0.113.9/24", "label": "Plant uplink"},
    )
    scope = Scope.objects.get()
    assert response.status_code == 302
    assert scope.value == "203.0.113.0/24"
    assert AuditEvent.objects.filter(action="scope.created", target_id=str(scope.pk)).exists()


def test_invalid_and_duplicate_scopes_are_rejected(client, member):
    user, org, _ = member()
    client.force_login(user)
    url = reverse("scopes:create", args=[org.slug])
    assert client.post(url, {"kind": "cidr", "value": "10.0.0.0/8"}).status_code == 400
    client.post(url, {"kind": "domain", "value": "example.org"})
    response = client.post(url, {"kind": "domain", "value": "EXAMPLE.org."})
    assert response.status_code == 400
    assert b"already exists" in response.content


def test_scopes_of_other_organizations_are_invisible(client, member):
    user, _org, _ = member()
    _, other_org, _ = member()
    other_scope = Scope.objects.create(
        organization=other_org, kind=Scope.Kind.DOMAIN, value="example.org"
    )
    client.force_login(user)
    response = client.get(reverse("scopes:detail", args=[other_org.slug, other_scope.pk]))
    assert response.status_code == 404


def test_starting_a_dns_proof_shows_instructions(client, member):
    user, org, _ = member()
    scope = Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value="example.org")
    client.force_login(user)
    client.post(reverse("scopes:proof_start", args=[org.slug, scope.pk]), {"method": "dns_txt"})
    proof = OwnershipProof.objects.get()
    content = client.get(reverse("scopes:detail", args=[org.slug, scope.pk])).content.decode()
    assert "_exposure-ownership.example.org" in content
    assert f"exposure-ownership={proof.token}" in content


def test_check_view_runs_the_check(client, member, monkeypatch):
    user, org, _ = member()
    scope = Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value="example.org")
    proof = verification.start_proof(scope, OwnershipProof.Method.DNS_TXT, requested_by=user)
    monkeypatch.setattr(
        verification, "observe_txt", lambda name: Observed([verification.expected_txt(proof)])
    )
    client.force_login(user)
    response = client.post(
        reverse("scopes:proof_check", args=[org.slug, scope.pk, proof.pk]), follow=True
    )
    assert b"TXT record found" in response.content
    assert Scope.objects.get(pk=scope.pk).is_active


def test_attestation_queue_is_staff_only(client, member, make_user):
    requester, org, _ = member()
    scope = Scope.objects.create(organization=org, kind=Scope.Kind.CIDR, value="203.0.113.0/24")
    proof = verification.start_proof(
        scope, OwnershipProof.Method.ATTESTATION, requested_by=requester, note="ISP ticket 42"
    )
    client.force_login(requester)
    assert client.get(reverse("staff:attestations")).status_code == 403

    staff = make_user(is_staff=True)
    client.force_login(staff)
    page = client.get(reverse("staff:attestations"))
    assert b"203.0.113.0/24" in page.content
    assert b"ISP ticket 42" in page.content
    client.post(
        reverse("staff:attestation_decide", args=[proof.pk]),
        {"decision": "approve", "justification": "Confirmed with the ISP by phone, ticket 42."},
    )
    proof.refresh_from_db()
    assert proof.status == OwnershipProof.Status.VERIFIED


def test_staff_cannot_attest_their_own_request(client, member, make_user):
    staff = make_user(is_staff=True)
    _, org, _ = member(user=staff)
    scope = Scope.objects.create(organization=org, kind=Scope.Kind.CIDR, value="203.0.113.0/24")
    proof = verification.start_proof(scope, OwnershipProof.Method.ATTESTATION, requested_by=staff)
    client.force_login(staff)
    response = client.post(
        reverse("staff:attestation_decide", args=[proof.pk]),
        {"decision": "approve", "justification": "I promise this is mine, trust me."},
        follow=True,
    )
    assert b"cannot decide on a request you made yourself" in response.content
    proof.refresh_from_db()
    assert proof.status == OwnershipProof.Status.PENDING


def test_dashboard_shows_scope_counts(client, member):
    user, org, _ = member()
    Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value="example.org")
    client.force_login(user)
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert b"0 / 1" in response.content
