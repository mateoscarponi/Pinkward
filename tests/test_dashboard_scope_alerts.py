"""The dashboard warns about a proof of ownership that lapsed or is about to."""

import pytest
from django.urls import reverse

from scopes.models import OwnershipProof, Scope
from tests.test_scope_lapse import _proof

pytestmark = pytest.mark.django_db
Method = OwnershipProof.Method


def _page(client, user, org):
    client.force_login(user)
    return client.get(reverse("orgs:dashboard", args=[org.slug])).content.decode()


def test_the_dashboard_lists_scopes_that_lapse_or_lapsed(client, member):
    user, org, _ = member()
    ending = Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value="example.org")
    _proof(ending, user, method=Method.ATTESTATION, valid_for_days=10)
    gone = Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value="example.net")
    _proof(gone, user, method=Method.DNS_TXT, valid_for_days=-2)

    body = _page(client, user, org)

    assert "We need you to confirm again that these are yours" in body
    assert "example.org" in body
    assert "unless you renew it" in body
    assert "example.net" in body
    assert "we hide its" in body


def test_no_warning_while_every_proof_is_healthy(client, member):
    user, org, _ = member()
    healthy = Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value="example.org")
    _proof(healthy, user, method=Method.DNS_TXT, valid_for_days=60)

    assert "We need you to confirm again that these are yours" not in _page(client, user, org)
