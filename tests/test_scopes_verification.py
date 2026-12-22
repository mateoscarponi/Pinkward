import ipaddress
from datetime import timedelta

import pytest
from django.core.exceptions import PermissionDenied, ValidationError
from django.utils import timezone

from core import netsafe
from core.models import AuditEvent
from scopes import resolvers, verification
from scopes.models import OwnershipProof, Scope
from scopes.resolvers import Observed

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
        return Observed(["unrelated", verification.expected_txt(proof)])

    monkeypatch.setattr(verification, "observe_txt", fake_txt)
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
    monkeypatch.setattr(verification, "observe_txt", lambda name: Observed([]))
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
        verification, "observe_txt", lambda name: Observed([verification.expected_txt(proof)])
    )
    assert not verification.check_proof(proof).ok
    proof.refresh_from_db()
    assert proof.status == Status.EXPIRED


def test_https_file_proof(domain_scope, monkeypatch):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.HTTPS_FILE, requested_by=user)
    requested = {}

    def fake_get(host, path, max_bytes, address=None):
        requested.update(host=host, path=path, address=address)
        return netsafe.FetchResult(200, proof.token.encode() + b"\n", False, address)

    monkeypatch.setattr(netsafe, "https_get", fake_get)
    seen = Observed(["2001:db8::7", "198.51.100.7"], answered=3, asked=3)
    monkeypatch.setattr(verification, "observe_addresses", lambda name: seen)
    assert verification.check_proof(proof).ok
    assert requested == {
        "host": "example.org",
        "path": f"/.well-known/exposure-ownership/{proof.challenge_id}",
        "address": "198.51.100.7",  # one that every resolver gives, IPv4 first
    }
    proof.refresh_from_db()
    assert proof.evidence == {
        "resolvers": 3,
        "answered": 3,
        "signed": False,
        "address": "198.51.100.7",
    }


@pytest.mark.parametrize(
    ("seen", "message", "reached"),
    [
        # Only this computer's resolver would have been asked before: one poisoned answer.
        (
            Observed([], answered=1, asked=3, problem="Only 1 of 3 DNS resolvers answered."),
            "1 of 3",
            True,
        ),
        (Observed([], answered=0, asked=3), "Too few DNS resolvers", False),
        (Observed([], answered=3, asked=3), "no address in common", True),
        (
            Observed(["198.51.100.7"], answered=3, asked=3, alias="sites.hosting.example"),
            "is an alias of sites.hosting.example",
            True,
        ),
    ],
)
def test_the_https_file_is_fetched_only_where_every_resolver_points(
    domain_scope, monkeypatch, seen, message, reached
):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.HTTPS_FILE, requested_by=user)

    def never(*args, **kwargs):
        raise AssertionError("nothing may be fetched")

    monkeypatch.setattr(netsafe, "https_get", never)
    monkeypatch.setattr(verification, "observe_addresses", lambda name: seen)
    result = verification.check_proof(proof)
    assert not result.ok
    assert message in result.detail
    assert result.reached is reached
    proof.refresh_from_db()
    assert proof.status == Status.PENDING


def test_addresses_are_what_all_the_resolvers_give(monkeypatch, settings):
    settings.OWNERSHIP_RESOLVERS = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    answers = {
        "192.0.2.1": ({"198.51.100.7", "198.51.100.8"}, False, ""),
        "192.0.2.2": ({"198.51.100.7"}, False, ""),
        "192.0.2.3": ({"203.0.113.66", "198.51.100.7"}, False, ""),
    }
    monkeypatch.setattr(resolvers, "_ask_addresses", lambda server, name: answers[server])
    seen = resolvers.observe_addresses("example.org")
    assert (seen.records, seen.problem, seen.answered) == (["198.51.100.7"], "", 3)
    # One resolver was made to point somewhere else: nothing in common, nothing to fetch.
    answers["192.0.2.3"] = ({"203.0.113.66"}, False, "")
    assert resolvers.observe_addresses("example.org").records == []
    answers["192.0.2.2"] = answers["192.0.2.3"] = None
    seen = resolvers.observe_addresses("example.org")
    assert seen.answered == 1
    assert "Only 1 of 3" in seen.problem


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

    def fake_get(host, path, max_bytes, address=None):
        if isinstance(behaviour, Exception):
            raise behaviour
        return behaviour

    monkeypatch.setattr(netsafe, "https_get", fake_get)
    monkeypatch.setattr(verification, "observe_addresses", lambda name: Observed(["1.1.1.1"], 3, 3))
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
        "observe_txt",
        lambda name: Observed([verification.expected_txt(proof)] if name in published else []),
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
    monkeypatch.setattr(verification, "observe_txt", lambda name: Observed([]))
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
        verification, "observe_txt", lambda name: Observed([verification.expected_txt(proof)])
    )
    verification.check_proof(proof)
    verification.revoke(proof, actor=user)
    assert not Scope.objects.get(pk=scope.pk).is_active


def test_refresh_renews_due_proofs_and_expires_lapsed_ones(
    domain_scope, network_scope, monkeypatch
):
    scope, user = domain_scope
    due = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    monkeypatch.setattr(
        verification, "observe_txt", lambda name: Observed([verification.expected_txt(due)])
    )
    verification.check_proof(due)
    OwnershipProof.objects.filter(pk=due.pk).update(
        valid_until=timezone.now() + timedelta(days=3),
        last_checked_at=timezone.now() - timedelta(days=1),
    )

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


class Zone:
    """Fake resolvers: what each server answers for a name, as (records, signed, alias)."""

    def __init__(self, monkeypatch, settings, answers):
        settings.OWNERSHIP_RESOLVERS = list(answers)
        monkeypatch.setattr(resolvers, "_ask", lambda server, name: answers[server])


GOOD = ({"token"}, True, "")


def test_every_resolver_that_answers_must_agree(monkeypatch, settings):
    Zone(monkeypatch, settings, {"a": GOOD, "b": GOOD, "c": None})
    seen = resolvers.observe_txt("x.example")
    assert (seen.records, seen.answered, seen.asked, seen.signed) == (["token"], 2, 3, True)
    # One poisoned cache is not a proof.
    Zone(monkeypatch, settings, {"a": GOOD, "b": (set(), False, ""), "c": (set(), False, "")})
    seen = resolvers.observe_txt("x.example")
    assert seen.records == []
    assert "do not agree" in seen.problem
    # Nor is one answer out of three.
    Zone(monkeypatch, settings, {"a": GOOD, "b": None, "c": None})
    seen = resolvers.observe_txt("x.example")
    assert seen.records == []
    assert "Only 1 of 3" in seen.problem
    # An instance with a single resolver of its own still works.
    Zone(monkeypatch, settings, {"a": GOOD})
    assert resolvers.observe_txt("x.example").records == ["token"]


def test_an_alias_to_somebody_elses_zone_is_refused(domain_scope, monkeypatch):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    value = verification.expected_txt(proof)
    for alias, ok in (("challenge.attacker.example", False), ("proof.example.org", True)):
        monkeypatch.setattr(
            verification, "observe_txt", lambda name, alias=alias: Observed([value], alias=alias)
        )
        assert verification.check_proof(proof).ok is ok


def _checked_two_days_ago(proof):
    OwnershipProof.objects.filter(pk=proof.pk).update(
        last_checked_at=timezone.now() - timedelta(days=2)
    )


def test_a_domain_that_changes_hands_closes_within_days(domain_scope, monkeypatch):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    good = Observed([verification.expected_txt(proof)], answered=3, asked=3, signed=True)
    monkeypatch.setattr(verification, "observe_txt", lambda name: good)
    verification.check_proof(proof)
    proof.refresh_from_db()
    assert proof.evidence == {"resolvers": 3, "answered": 3, "signed": True}
    assert verification.refresh_due_proofs()["rechecked"] == 0  # checked today

    _checked_two_days_ago(proof)
    monkeypatch.setattr(verification, "observe_txt", lambda name: Observed([]))
    assert verification.refresh_due_proofs()["rechecked"] == 1
    proof.refresh_from_db()
    left = proof.valid_until - timezone.now()
    assert timedelta(days=2) < left <= timedelta(days=3)
    scope.refresh_from_db()
    assert scope.is_active  # a few days to put it back
    assert scope.verification_alert()["state"] == "lapsing"

    # A second failure does not buy more time, and a good answer restores the proof.
    _checked_two_days_ago(proof)
    verification.refresh_due_proofs()
    proof.refresh_from_db()
    assert proof.valid_until - timezone.now() <= left
    _checked_two_days_ago(proof)
    monkeypatch.setattr(verification, "observe_txt", lambda name: good)
    verification.refresh_due_proofs()
    proof.refresh_from_db()
    assert proof.valid_until > timezone.now() + timedelta(days=80)


def test_silence_gets_more_time_than_a_no(domain_scope, monkeypatch):
    scope, user = domain_scope
    proof = verification.start_proof(scope, Method.DNS_TXT, requested_by=user)
    good = Observed([verification.expected_txt(proof)])
    monkeypatch.setattr(verification, "observe_txt", lambda name: good)
    verification.check_proof(proof)
    _checked_two_days_ago(proof)
    monkeypatch.setattr(verification, "observe_txt", lambda name: Observed([], answered=0))
    verification.refresh_due_proofs()
    proof.refresh_from_db()
    assert timedelta(days=13) < proof.valid_until - timezone.now() <= timedelta(days=14)


def test_a_resolver_answer_is_read_with_its_signature_and_alias(monkeypatch):
    import dns.flags
    import dns.message
    import dns.name
    import dns.resolver
    import dns.rrset

    name = dns.name.from_text("ok.example.")

    class Answer:
        rrset = dns.rrset.from_text(name, 60, "IN", "TXT", '"exposure-" "ownership=abc"')
        canonical_name = dns.name.from_text("other.example.")
        response = dns.message.make_response(dns.message.make_query(name, "TXT"))

    Answer.response.flags |= dns.flags.AD

    def resolve(self, asked, rtype, raise_on_no_answer):
        if asked == "missing.example.":
            raise dns.resolver.NXDOMAIN()
        if asked == "slow.example.":
            raise dns.exception.Timeout()
        return Answer

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)
    assert resolvers._ask("9.9.9.9", "ok.example") == (
        {"exposure-ownership=abc"},
        True,
        "other.example",
    )
    assert resolvers._ask("9.9.9.9", "missing.example") == (set(), False, "")
    assert resolvers._ask("9.9.9.9", "slow.example") is None


def test_refresh_task_runs():
    from scopes.tasks import refresh_ownership_proofs

    assert refresh_ownership_proofs() == {"rechecked": 0, "renewed": 0, "expired": 0}
