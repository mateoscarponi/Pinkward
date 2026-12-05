import ipaddress
from datetime import timedelta

import pytest
from django.core.exceptions import PermissionDenied, ValidationError
from django.utils import timezone

from core import netsafe
from core.models import AuditEvent
from scopes import verification
from scopes.models import OwnershipProof, Scope

pytestmark = pytest.mark.django_db
Method = OwnershipProof.Method
Status = OwnershipProof.Status


@pytest.fixture
def domain_scope(member):
    user, org, _ = member()
    return Scope.objects.create(organization=org, kind=Scope.Kind.DOMAIN, value="example.org"), user


@pytest.fixture
def network_scope(member):
    user, org, _ = member()
    scope = Scope.objects.create(organization=org, kind=Scope.Kind.CIDR, value="203.0.113.0/24")
    return scope, user


def test_methods_depend_on_scope_type_and_size(make_org):
    org = make_org()
    domain = Scope(organization=org, kind=Scope.Kind.DOMAIN, value="example.org")
    small = Scope(organization=org, kind=Scope.Kind.CIDR, value="203.0.113.0/24")
    large = Scope(organization=org, kind=Scope.Kind.CIDR, value="198.18.0.0/18")
    v6 = Scope(organization=org, kind=Scope.Kind.CIDR, value="2001:db8::/40")
    assert verification.methods_for(domain) == [
        Method.DNS_TXT,
        Method.HTTPS_FILE,
        Method.ATTESTATION,
    ]
    assert verification.methods_for(small) == [
        Method.REVERSE_DNS_TXT,
        Method.REGISTRY_RDNS,
        Method.ATTESTATION,
    ]
    assert verification.methods_for(large) == [Method.ATTESTATION]
    assert verification.methods_for(v6) == [Method.ATTESTATION]


def test_reverse_dns_names_cover_every_slash_24():
    names = verification.reverse_dns_names(ipaddress.ip_network("198.51.96.0/22"))
    assert names == [
        "0.96.51.198.in-addr.arpa",
        "0.97.51.198.in-addr.arpa",
        "0.98.51.198.in-addr.arpa",
        "0.99.51.198.in-addr.arpa",
    ]
    assert verification.reverse_dns_names(ipaddress.ip_network("203.0.113.16/28")) == [
        "16.113.0.203.in-addr.arpa"
    ]
    v6 = verification.reverse_dns_names(ipaddress.ip_network("2001:db8:abcd::/48"))
    assert v6[0].endswith(".ip6.arpa")
    with pytest.raises(ValidationError):
        verification.reverse_dns_names(ipaddress.ip_network("198.18.0.0/19"))


def test_start_proof_issues_a_random_expiring_challenge(domain_scope):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    assert len(proof.token) >= 43
    assert proof.challenge_expires_at > timezone.now() + timedelta(days=6)
    other = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    assert other.token != proof.token
    assert AuditEvent.objects.filter(action="scope.proof_started").count() == 2


def test_unavailable_method_is_rejected(network_scope):
    scope, user = network_scope
    with pytest.raises(ValidationError):
        verification.start_proof(scope, Method.HTTPS_FILE, requested_by=user)


def test_dns_txt_success_verifies_scope(domain_scope, monkeypatch):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    seen = {}

    def fake_txt(name):
        seen["name"] = name
        return ["unrelated", verification.expected_txt(proof)]

    monkeypatch.setattr(verification, "txt_records", fake_txt)
    result = verification.check_proof(proof)
    proof.refresh_from_db()
    scope.refresh_from_db()
    assert result.ok
    assert seen["name"] == "_exposure-ownership.example.org"
    assert proof.status == Status.VERIFIED
    assert proof.valid_until > timezone.now() + timedelta(days=89)
    assert scope.is_active
    assert Scope.objects.active().filter(pk=scope.pk).exists()


def test_dns_txt_failure_keeps_scope_unverified(domain_scope, monkeypatch):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    monkeypatch.setattr(verification, "txt_records", lambda name: [])
    result = verification.check_proof(proof)
    proof.refresh_from_db()
    assert not result.ok
    assert proof.status == Status.PENDING
    assert proof.last_error
    assert not Scope.objects.get(pk=scope.pk).is_active


def test_expired_challenge_cannot_be_verified(domain_scope, monkeypatch):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    OwnershipProof.objects.filter(pk=proof.pk).update(
        challenge_expires_at=timezone.now() - timedelta(minutes=1)
    )
    proof.refresh_from_db()
    monkeypatch.setattr(
        verification, "txt_records", lambda name: [verification.expected_txt(proof)]
    )
    assert not verification.check_proof(proof).ok
    proof.refresh_from_db()
    assert proof.status == Status.EXPIRED


def test_https_file_proof(domain_scope, monkeypatch):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.HTTPS_FILE, requested_by=user)
    requested = {}

    def fake_get(host, path, max_bytes):
        requested.update(host=host, path=path)
        return netsafe.FetchResult(200, proof.token.encode() + b"\n", False, "1.1.1.1")

    monkeypatch.setattr(netsafe, "https_get", fake_get)
    assert verification.check_proof(proof).ok
    assert requested == {
        "host": "example.org",
        "path": f"/.well-known/exposure-ownership/{proof.challenge_id}",
    }


@pytest.mark.parametrize(
    ("behaviour", "message"),
    [
        (netsafe.FetchResult(404, b"", False, "1.1.1.1"), "HTTP 404"),
        (netsafe.FetchResult(200, b"wrong", False, "1.1.1.1"), "expected token"),
        (netsafe.UnsafeDestinationError("x"), "non-public"),
        (netsafe.FetchError("x"), "Could not fetch"),
    ],
)
def test_https_file_failures(domain_scope, monkeypatch, behaviour, message):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.HTTPS_FILE, requested_by=user)

    def fake_get(host, path, max_bytes):
        if isinstance(behaviour, Exception):
            raise behaviour
        return behaviour

    monkeypatch.setattr(netsafe, "https_get", fake_get)
    result = verification.check_proof(proof)
    assert not result.ok
    assert message in result.detail


def test_reverse_dns_requires_every_name(make_org, make_user, monkeypatch):
    org, user = make_org(), make_user()
    scope = Scope.objects.create(organization=org, kind=Scope.Kind.CIDR, value="198.51.96.0/22")
    proof = verification.start_proof(scope, Method.REVERSE_DNS_TXT, requested_by=user)
    published = {"0.96.51.198.in-addr.arpa", "0.97.51.198.in-addr.arpa"}
    monkeypatch.setattr(
        verification,
        "txt_records",
        lambda name: [verification.expected_txt(proof)] if name in published else [],
    )
    result = verification.check_proof(proof)
    assert not result.ok
    assert "2 missing" in result.detail
    published.update({"0.98.51.198.in-addr.arpa", "0.99.51.198.in-addr.arpa"})
    assert verification.check_proof(proof).ok


def test_checks_are_rate_limited(domain_scope, monkeypatch, settings):
    settings.OWNERSHIP_CHECKS_PER_HOUR = 2
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    monkeypatch.setattr(verification, "txt_records", lambda name: [])
    verification.check_proof(proof)
    verification.check_proof(proof)
    assert "Too many checks" in verification.check_proof(proof).detail


def test_attestation_rules(network_scope, make_user):
    scope, requester = network_scope
    proof = verification.start_proof(scope, Method.ATTESTATION, requested_by=requester)
    staff = make_user(is_staff=True)
    with pytest.raises(PermissionDenied):
        verification.attest(proof, attester=make_user(), justification="x" * 30)
    requester.is_staff = True
    with pytest.raises(PermissionDenied):
        verification.attest(proof, attester=requester, justification="x" * 30)
    with pytest.raises(ValidationError):
        verification.attest(proof, attester=staff, justification="too short")
    verification.attest(
        proof, attester=staff, justification="Confirmed allocation with the ISP, ticket 1234."
    )
    proof.refresh_from_db()
    assert proof.status == Status.VERIFIED
    assert proof.attested_by == staff
    assert proof.valid_until > timezone.now() + timedelta(days=364)
    assert Scope.objects.get(pk=scope.pk).is_active
    assert AuditEvent.objects.filter(action="scope.attested", actor=staff).exists()
    with pytest.raises(ValidationError):
        verification.check_proof(proof)


def test_attestation_rejection(network_scope, make_user):
    scope, requester = network_scope
    proof = verification.start_proof(scope, Method.ATTESTATION, requested_by=requester)
    verification.reject_attestation(
        proof, reviewer=make_user(is_staff=True), reason="Could not confirm."
    )
    proof.refresh_from_db()
    assert proof.status == Status.REJECTED
    assert not Scope.objects.get(pk=scope.pk).is_active


def test_revoking_the_only_proof_deactivates_the_scope(domain_scope, monkeypatch):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    monkeypatch.setattr(
        verification, "txt_records", lambda name: [verification.expected_txt(proof)]
    )
    verification.check_proof(proof)
    verification.revoke(proof, actor=user)
    assert not Scope.objects.get(pk=scope.pk).is_active


def test_refresh_renews_due_proofs_and_expires_lapsed_ones(
    domain_scope, network_scope, monkeypatch
):
    scope, user = domain_scope
    due = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    monkeypatch.setattr(verification, "txt_records", lambda name: [verification.expected_txt(due)])
    verification.check_proof(due)
    OwnershipProof.objects.filter(pk=due.pk).update(valid_until=timezone.now() + timedelta(days=3))

    net_scope, net_user = network_scope
    lapsed = verification.start_proof(net_scope, Method.ATTESTATION, requested_by=net_user)
    OwnershipProof.objects.filter(pk=lapsed.pk).update(
        status=Status.VERIFIED, valid_until=timezone.now() - timedelta(days=1)
    )

    stats = verification.refresh_due_proofs()
    assert stats == {"rechecked": 1, "renewed": 1, "expired": 1}
    due.refresh_from_db()
    lapsed.refresh_from_db()
    assert due.valid_until > timezone.now() + timedelta(days=80)
    assert lapsed.status == Status.EXPIRED


def test_scope_membership_helpers(make_org):
    org = make_org()
    net = Scope(organization=org, kind=Scope.Kind.CIDR, value="203.0.113.0/24")
    dom = Scope(organization=org, kind=Scope.Kind.DOMAIN, value="example.org")
    assert net.contains_ip("203.0.113.9")
    assert not net.contains_ip("203.0.114.9")
    assert not net.contains_ip("not-an-ip")
    assert not net.contains_ip("2001:db8::1")
    assert dom.contains_hostname("plc.plant.example.org.")
    assert dom.contains_hostname("example.org")
    assert not dom.contains_hostname("badexample.org")
    assert not net.contains_hostname("example.org")


def test_txt_records_joins_strings_and_swallows_dns_errors(monkeypatch, settings):
    import dns.exception
    import dns.resolver

    settings.DNS_RESOLVERS = ["9.9.9.9"]

    class FakeRdata:
        strings = (b"exposure-", b"ownership=abc")

    class FakeResolver:
        def resolve(self, name, rtype):
            assert rtype == "TXT"
            if name == "missing.example":
                raise dns.resolver.NXDOMAIN()
            if name == "slow.example":
                raise dns.exception.Timeout()
            return [FakeRdata()]

    monkeypatch.setattr(verification.dns.resolver, "Resolver", FakeResolver)
    assert verification.txt_records("ok.example") == ["exposure-ownership=abc"]
    assert verification.txt_records("missing.example") == []
    assert verification.txt_records("slow.example") == []


def test_refresh_task_runs():
    from scopes.tasks import refresh_ownership_proofs

    assert refresh_ownership_proofs() == {"rechecked": 0, "renewed": 0, "expired": 0}
