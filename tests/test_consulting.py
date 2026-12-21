"""Consultants who advise several organizations (ADR 0019).

A consultant sees an organization only through a grant that one of its administrators gave: read
only or read and work, never administrator, for a purpose, until a date, revocable, and written in
that organization's activity record. The isolation tests read every organization URL from the URL
configuration itself, so a new page cannot skip the check, and prove that nothing of one
organization reaches a person of another: not a page, not a download, not a change. Nothing here
reaches the network.
"""

from __future__ import annotations

import io
import re
import zipfile
from datetime import timedelta

import pytest
from django.apps import apps
from django.contrib.admin.sites import site as admin_site
from django.core.management import call_command
from django.db import IntegrityError, transaction
from django.db.models import Value
from django.db.models.functions import Concat
from django.test import RequestFactory, override_settings
from django.urls import URLResolver, get_resolver, reverse
from django.utils import timezone

from api.models import ApiToken
from assistant.models import Draft
from brandaudit.models import BrandAnswer, BrandFact
from callbacks.models import CallbackDrill
from cloud.models import CloudAccount
from config.settings import CELERY_BEAT_SCHEDULE
from consulting import access, services, tasks, training
from consulting.forms import GrantForm
from consulting.models import Consultant, Grant, today
from core import audit_chain, local_mode, navigation
from core.models import AuditEvent
from disclosure.models import ResearchReport
from dmarc.models import MailDomain, Report
from drills.models import Drill
from integrations.models import Integration
from intel.models import Tripwire
from inventory.management.commands.load_training_data import DEFAULT_NAMES
from inventory.models import Asset, ImportBatch
from leaks.models import LeakedLogins
from lookalikes.models import Lookalike
from networks.models import NetworkCandidate
from notices.models import Notice
from orgs.access import get_membership
from orgs.models import Membership, Organization
from packages.models import PackageChoice, PackageFile, PackageName
from pages.models import Chatbot, WatchedPage
from programs.models import Participation
from receipts.models import Receipt
from remediation.models import Finding, PlanStep, RiskAcceptance
from remediation.prioritization import PRIORITY_RANK
from remediation.views import deadline_counts, visible_findings
from reports import services as reports
from reports.models import ScoreSnapshot
from reposecrets.models import FoundSecret, Repository
from scopes.models import OwnershipProof, Scope
from tests.test_inventory_import import verified_scope
from tests.test_local_mode import local
from validation.models import TestRun
from vendors.models import Vendor, VendorAccess, VendorEvidence

pytestmark = pytest.mark.django_db

ADMIN = Membership.Role.ADMIN
ANALYST = Membership.Role.ANALYST
VIEWER = Membership.Role.VIEWER
READ = Grant.Level.VIEWER
WORK = Grant.Level.ANALYST
ROLES = {value for value, _ in Membership.Role.choices}
# Not behind a sign-in: a log forwarder posts alert confirmations here, signed with the
# organization's own secret. Without it the answer is 403, the same as for no organization.
SIGNED_HOOKS = {"drills.views.webhook"}
PARAMETER = re.compile(r"<(?:\w+:)?(\w+)>")
# What would show that the logistics company leaked: its name and address, and the mark the
# isolation fixture puts on its problems, vendors and networks.
# Long enough that no random token (a CSRF token, a nonce) contains one by chance.
MARKERS = (b"zq7mark", b"saltmarsh")


# --- Helpers ------------------------------------------------------------------------------------


def make_consultant(make_user, username="advisor", firm="Harbor Advisory", **user_fields):
    user = make_user(username=username, **user_fields)
    Consultant.objects.create(user=user, firm=firm)
    return user


def grant(org, user, level=READ, *, days=30, by=None, purpose="Monthly review") -> Grant:
    return services.grant_access(
        org,
        consultant=user.consultant,
        level=level,
        purpose=purpose,
        ends_on=today() + timedelta(days=days),
        by=by,
    )


def login(client, user):
    client.force_login(user)
    return client


def actions(org, prefix="consulting.") -> list[str]:
    return list(
        AuditEvent.objects.filter(organization=org, action__startswith=prefix)
        .order_by("pk")
        .values_list("action", flat=True)
    )


_ports = iter(range(2000, 60000))


def make_finding(org, priority, *, status=Finding.Status.OPEN, due_in=7, resolved_ago=None):
    """A finding on a new service inside the organization's verified network. ``due_in`` days
    from now (negative: late); a resolved one was fixed ``resolved_ago`` days ago."""
    now = timezone.now()
    asset = Asset.objects.create(
        organization=org,
        scope=org.network,
        ip="192.0.2.40",
        port=next(_ports),
        first_seen=now,
        last_seen=now,
    )
    return Finding.objects.create(
        organization=org,
        asset=asset,
        fingerprint_id="redis",
        title=f"Open service on port {asset.port}",
        priority=priority,
        priority_rank=PRIORITY_RANK[priority],
        score=60,
        status=status,
        first_seen=now - timedelta(days=60),
        last_seen=now,
        due_at=now + timedelta(days=due_in) if due_in is not None else None,
        resolved_at=now - timedelta(days=resolved_ago) if resolved_ago is not None else None,
    )


@pytest.fixture
def org(member):
    """An organization with an administrator, an analyst and a viewer, and a verified network."""
    admin, organization, _ = member(role=ADMIN, name="Harbour Works")
    analyst, _, _ = member(role=ANALYST, org=organization)
    viewer, _, _ = member(role=VIEWER, org=organization)
    organization.admin, organization.analyst, organization.viewer = admin, analyst, viewer
    organization.network = verified_scope(organization, "192.0.2.0/24")
    return organization


@pytest.fixture
def other(member):
    """Another organization, with its own administrator and network."""
    admin, organization, _ = member(role=ADMIN, name="Quayside Freight")
    organization.admin = admin
    organization.network = verified_scope(organization, "198.51.100.0/24")
    return organization


@pytest.fixture
def advisor(make_user):
    return make_consultant(make_user, email="advisor@example.com")


# --- Every organization URL checks who may see it -----------------------------------------------


def _walk(patterns, prefix=""):
    for pattern in patterns:
        if isinstance(pattern, URLResolver):
            yield from _walk(pattern.url_patterns, prefix + str(pattern.pattern))
        else:
            yield prefix + str(pattern.pattern), pattern.callback


def organization_routes() -> list[tuple[str, object]]:
    """Every URL with an organization in its path, read from the URL configuration itself."""
    return [
        (route, view)
        for route, view in _walk(get_resolver().url_patterns)
        if "<slug:org_slug>" in route
    ]


def _name(view) -> str:
    return f"{view.__module__}.{view.__name__}"


def test_every_organization_url_checks_membership_or_a_grant():
    routes = organization_routes()
    assert len(routes) > 100
    unchecked = [
        route
        for route, view in routes
        if _name(view) not in SIGNED_HOOKS
        and getattr(view, "tenant_minimum_role", None) not in ROLES
    ]
    assert unchecked == []
    assert {_name(view) for _, view in routes} >= SIGNED_HOOKS
    # The mark survives the decorators around it, such as the one that wants a POST.
    roles = {_name(view): getattr(view, "tenant_minimum_role", None) for _, view in routes}
    assert roles["consulting.views.grant_end"] == ADMIN
    assert roles["consulting.views.grants"] == VIEWER


# --- Nothing crosses between organizations: every URL, real data --------------------------------


def _first(model, **lookup):
    return model.objects.filter(**lookup).order_by("pk").values_list("pk", flat=True).first()


def object_ids(org) -> dict:
    """One real object of ``org`` for each kind of id an organization URL takes."""
    finding = (
        Finding.objects.filter(organization=org, steps__isnull=False).order_by("pk").first()
        or Finding.objects.filter(organization=org).order_by("pk").first()
    )
    scope_id = _first(Scope, organization=org)
    return {
        "scope_id": scope_id,
        "proof_id": _first(OwnershipProof, scope_id=scope_id),
        "batch_id": _first(ImportBatch, organization=org),
        "asset_id": _first(Asset, organization=org),
        "lookalike_id": _first(Lookalike, organization=org),
        "candidate_id": _first(NetworkCandidate, organization=org),
        "domain_id": _first(MailDomain, organization=org),
        "report_id": _first(Report, organization=org),
        "account_id": _first(CloudAccount, organization=org),
        "vendor_id": _first(Vendor, organization=org),
        "evidence_id": _first(VendorEvidence, vendor__organization=org),
        "access_id": _first(VendorAccess, vendor__organization=org),
        "finding_id": finding.pk if finding else None,
        "step_id": _first(PlanStep, finding=finding),
        "acceptance_id": _first(RiskAcceptance, finding=finding),
        "draft_id": _first(Draft, organization=org),
        "integration_id": _first(Integration, organization=org),
        "notice_id": _first(Notice, organization=org),
        "run_id": _first(TestRun, organization=org),
        "drill_id": _first(Drill, organization=org),
        "grant_id": _first(Grant, organization=org),
        "answer_id": _first(BrandAnswer, organization=org),
        "research_id": _first(ResearchReport, organization=org),
        "leak_id": _first(LeakedLogins, check_of__organization=org),
        "secret_id": _first(FoundSecret, repository__organization=org),
        "repository_id": _first(Repository, organization=org),
        "fact_id": _first(BrandFact, organization=org),
        "page_id": _first(WatchedPage, organization=org),
        "callback_id": _first(CallbackDrill, organization=org, done_at=None),
        "chatbot_id": _first(Chatbot, organization=org),
        "tripwire_id": _first(Tripwire, organization=org),
        "file_id": _first(PackageFile, organization=org),
        "name_id": _first(PackageName, file__organization=org),
        "receipt_id": _first(Receipt, organization=org),
        "participation_id": _first(Participation, organization=org),
        "choice_id": _first(PackageChoice, organization=org),
        "token_id": _first(ApiToken, organization=org),
        "key": f"f{finding.pk}" if finding else None,
    }


def url(route: str, slug: str, ids: dict) -> str | None:
    """The path of ``route`` for organization ``slug``; None if ``ids`` lacks one of its parts."""
    values = {"org_slug": slug, **ids}
    names = PARAMETER.findall(route)
    if any(values.get(name) is None for name in names):
        return None
    return "/" + PARAMETER.sub(lambda match: str(values[match.group(1)]), route)


def _org_lookup(model) -> str | None:
    """How ``model`` reaches its organization, through at most two foreign keys."""
    relations = [
        field
        for field in model._meta.concrete_fields
        if field.is_relation and (field.many_to_one or field.one_to_one)
    ]
    for field in relations:
        if field.related_model is Organization:
            return field.name
    for field in relations:
        for inner in field.related_model._meta.concrete_fields:
            if inner.is_relation and inner.related_model is Organization:
                return f"{field.name}__{inner.name}"
    return None


def tenant_rows(org) -> dict:
    """Every row of ``org``, in every table that leads to an organization: read from the
    models themselves, so a new table is included without editing this test."""
    rows = {"orgs.Organization": list(Organization.objects.filter(pk=org.pk).values())}
    for model in apps.get_models():
        lookup = _org_lookup(model)
        if lookup is not None and model is not Organization:
            rows[model._meta.label] = list(
                model.objects.filter(**{lookup: org}).order_by("pk").values()
            )
    return rows


def body(response) -> bytes:
    """Everything a response sends, with downloaded archives opened."""
    content = (
        b"".join(response.streaming_content) if response.streaming else bytes(response.content)
    )
    if content.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            return b"\n".join(archive.read(name) for name in archive.namelist())
    return content


@pytest.fixture
def isolation(make_user, member):
    """Both training organizations with their recorded history. A consultant may work on the
    water utility (``a``), which also has an administrator of its own; nothing of the logistics
    company (``b``) may reach either of them. ``b`` has an object behind every kind of id an
    organization URL takes, and its problems, vendors, networks and name carry a mark."""
    make_user(username="trainer")
    for scenario in ("logistics", "water"):
        call_command(
            "load_training_data",
            username="trainer",
            scenario=scenario,
            history=True,
            stdout=io.StringIO(),
        )
    a = Organization.objects.get(name=DEFAULT_NAMES["water"])
    b = Organization.objects.get(name=DEFAULT_NAMES["logistics"])
    a_admin, _, _ = member(role=ADMIN, org=a)
    consultant = make_consultant(make_user)
    grant(a, consultant, WORK)
    # What the training data lacks in ``b``: a risk acceptance, a notice, a drill, and another
    # consultant's grant.
    finding = Finding.objects.filter(organization=b, steps__isnull=False).order_by("pk").first()
    RiskAcceptance.objects.create(
        finding=finding, reason="Replaced next month", expires_on=today() + timedelta(days=20)
    )
    Notice.objects.create(
        organization=b,
        recipient_email="soc@example.net",
        contact_source=Notice.ContactSource.values[0],
    )
    Drill.objects.create(
        organization=b,
        asset=finding.asset,
        fingerprint_id="redis",
        rule_ref="1000001",
        mode=Drill.Mode.values[0],
    )
    grant(b, make_consultant(make_user, username="elsewhere", firm="Elsewhere Partners"), READ)
    b.name = f"{b.name} ZQ7MARK"
    b.save(update_fields=["name"])
    Finding.objects.filter(organization=b).update(title=Concat(Value("ZQ7MARK "), "title"))
    Vendor.objects.filter(organization=b).update(name=Concat(Value("ZQ7MARK "), "name"))
    Scope.objects.filter(organization=b).update(label=Concat(Value("ZQ7MARK "), "label"))
    return a, b, a_admin, consultant


def test_nobody_of_one_organization_reaches_another_by_its_address(client, isolation):
    _a, b, a_admin, consultant = isolation
    ids = object_ids(b)
    routes = organization_routes()
    names = {name for route, _ in routes for name in PARAMETER.findall(route)}
    assert names - {"org_slug"} <= set(ids), "map every new kind of id in object_ids()"
    assert all(value is not None for value in ids.values())
    before = tenant_rows(b)
    for person in (consultant, a_admin):
        login(client, person)
        for route, view in routes:
            path = url(route, b.slug, ids)
            if _name(view) in SIGNED_HOOKS:
                # Unsigned: refused, exactly as for an organization that does not exist.
                assert client.post(path, data=b"x", content_type="text/plain").status_code == 403
                continue
            for method in (client.get, client.post):
                status = method(path).status_code
                # 405: the method is refused before anything else is read.
                assert status in (404, 405), (person.username, method.__name__, path, status)
    assert tenant_rows(b) == before
    assert audit_chain.verify(audit_chain.chain_for(b.pk)).ok


def test_nothing_of_another_organization_is_reached_through_its_ids(client, isolation):
    """``a``'s addresses with ``b``'s ids: the pages read ``a`` only, so they find nothing."""
    a, b, a_admin, consultant = isolation
    ids = object_ids(b)
    before = tenant_rows(b)
    tried = 0
    for person, allowed in ((consultant, {403, 404, 405}), (a_admin, {404, 405})):
        login(client, person)
        for route, view in organization_routes():
            if _name(view) in SIGNED_HOOKS or PARAMETER.findall(route) == ["org_slug"]:
                continue
            path = url(route, a.slug, ids)
            for method in (client.get, client.post):
                status = method(path).status_code
                # 403 only for the consultant, on pages above their level, before any lookup.
                assert status in allowed, (person.username, method.__name__, path, status)
                tried += 1
    assert tried > 100
    assert tenant_rows(b) == before


def test_no_page_download_or_menu_shows_another_organization(client, isolation):
    """Every page of ``a`` that its consultant and its administrator can open, the exports and
    the evidence pack included, and the pages outside any organization: nothing of ``b``."""
    a, _b, a_admin, consultant = isolation
    ids = object_ids(a)
    for person in (consultant, a_admin):
        login(client, person)
        seen = 0
        paths = [reverse("orgs:list"), reverse("portfolio")]
        for route, view in organization_routes():
            path = url(route, a.slug, ids)
            if path is not None and _name(view) not in SIGNED_HOOKS:
                paths.append(path)
        for path in paths:
            response = client.get(path)
            if response.status_code == 200:
                seen += 1
                content = body(response).lower()
                for marker in MARKERS:
                    at = content.find(marker)
                    assert at == -1, (person.username, path, content[max(at - 80, 0) : at + 80])
        assert seen > 40


def test_the_consultant_changes_only_the_organization_that_let_them_in(client, isolation):
    a, b, _, consultant = isolation
    login(client, consultant)
    finding = visible_findings(a).filter(status=Finding.Status.OPEN).first()
    step = finding.steps.first()
    response = client.post(reverse("remediation:step_toggle", args=[a.slug, finding.pk, step.pk]))
    assert response.status_code == 302
    step.refresh_from_db()
    assert step.done
    event = AuditEvent.objects.filter(organization=a).order_by("-pk").first()
    assert event.actor == consultant
    assert event.details["consultant"] is True
    assert audit_chain.verify(audit_chain.chain_for(a.pk)).ok
    # The grant is "Read and work": the same step in ``b`` is out of reach.
    other = visible_findings(b).filter(steps__isnull=False).first()
    response = client.post(
        reverse("remediation:step_toggle", args=[b.slug, other.pk, other.steps.first().pk])
    )
    assert response.status_code == 404
    assert not AuditEvent.objects.filter(organization=b, actor=consultant).exists()


# --- Grants: what they open, and when they stop ------------------------------------------------


def test_a_grant_opens_one_organization_at_its_level(client, org, other, advisor):
    grant(org, advisor, READ)
    login(client, advisor)
    assert client.get(reverse("orgs:dashboard", args=[org.slug])).status_code == 200
    assert client.get(reverse("remediation:list", args=[org.slug])).status_code == 200
    assert client.get(reverse("orgs:dashboard", args=[other.slug])).status_code == 404
    # Read only: a page that changes something answers 403, and so do administrators' pages.
    assert client.post(reverse("inventory:import_upload", args=[org.slug])).status_code == 403
    assert client.get(reverse("vendors:vendor_new", args=[org.slug])).status_code == 403
    assert client.post(reverse("scopes:create", args=[org.slug])).status_code == 403
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert b"You are: a consultant" in response.content
    assert b"Read only until" in response.content


def test_read_and_work_reaches_an_analyst_page_but_never_an_administrator_page(
    client, org, advisor
):
    grant(org, advisor, WORK)
    login(client, advisor)
    assert client.get(reverse("vendors:vendor_new", args=[org.slug])).status_code == 200
    for name in ("scopes:create", "cloud:connect", "integrations:add", "drills:rotate_secret"):
        assert client.post(reverse(name, args=[org.slug])).status_code == 403
    membership = get_membership(advisor, org.slug)
    assert membership.role == ANALYST
    assert not membership.has_role(ADMIN)
    assert membership.pk is None  # nothing is stored: it exists for the request only


def test_a_grant_can_never_name_an_administrator(org, advisor):
    with pytest.raises(IntegrityError), transaction.atomic():
        Grant.objects.create(
            organization=org,
            consultant=advisor.consultant,
            level=ADMIN,
            purpose="Everything",
            ends_on=today(),
        )
    form = GrantForm(
        {"consultant": "advisor", "level": ADMIN, "purpose": "x", "ends_on": today()},
        organization=org,
    )
    assert "level" in form.errors


def test_only_one_open_grant_per_consultant_and_organization(org, advisor):
    grant(org, advisor)
    with pytest.raises(ValueError, match="already has an open grant"):
        grant(org, advisor)
    with pytest.raises(IntegrityError), transaction.atomic():
        Grant.objects.create(
            organization=org,
            consultant=advisor.consultant,
            level=READ,
            purpose="Again",
            ends_on=today(),
        )


@pytest.mark.parametrize("how", ["revoked", "expired", "consultant_closed", "user_closed"])
def test_access_stops_at_once(client, org, advisor, how):
    given = grant(org, advisor)
    login(client, advisor)
    page = reverse("orgs:dashboard", args=[org.slug])
    assert client.get(page).status_code == 200
    if how == "revoked":
        services.end_access(given, reason=Grant.EndReason.REVOKED, by=org.admin)
    elif how == "expired":
        Grant.objects.filter(pk=given.pk).update(ends_on=today() - timedelta(days=1))
    elif how == "consultant_closed":
        Consultant.objects.filter(pk=advisor.consultant.pk).update(is_active=False)
    else:
        type(advisor).objects.filter(pk=advisor.pk).update(is_active=False)
    response = client.get(page)
    assert response.status_code in (302, 404)  # a closed user is signed out first
    assert access.membership_from_grant(advisor, org.slug) is None
    assert org not in [g.organization for g in services.active_grants(advisor)]


def test_the_last_day_is_included(org, advisor):
    given = grant(org, advisor, days=0)
    assert given.is_active()
    assert given.state() == "ending"
    assert given.days_left() == 0
    assert access.membership_from_grant(advisor, org.slug) is not None
    tomorrow = timezone.now() + timedelta(days=1)
    assert access.membership_from_grant(advisor, org.slug, now=tomorrow) is None
    assert given.state(today() + timedelta(days=1)) == Grant.EndReason.EXPIRED


def test_a_member_is_never_treated_as_a_consultant(client, org, advisor):
    grant(org, advisor, READ)
    Membership.objects.create(user=advisor, organization=org, role=ANALYST)
    membership = get_membership(advisor, org.slug)
    assert membership.pk is not None
    assert getattr(membership, "consultant_grant", None) is None
    finding = make_finding(org, Finding.Priority.URGENT)
    step = PlanStep.objects.create(finding=finding, order=1, title="Close the port")
    login(client, advisor)
    client.post(reverse("remediation:step_toggle", args=[org.slug, finding.pk, step.pk]))
    event = AuditEvent.objects.filter(organization=org, actor=advisor).get()
    assert "consultant" not in event.details


def test_last_seen_is_written_at_most_every_quarter_hour(org, advisor):
    given = grant(org, advisor)
    now = timezone.now()
    access.membership_from_grant(advisor, org.slug, now=now)
    given.refresh_from_db()
    assert given.last_used_at == now
    access.membership_from_grant(advisor, org.slug, now=now + timedelta(minutes=5))
    given.refresh_from_db()
    assert given.last_used_at == now
    later = now + access.TOUCH_EVERY
    access.membership_from_grant(advisor, org.slug, now=later)
    given.refresh_from_db()
    assert given.last_used_at == later
    assert access.membership_from_grant(None, org.slug) is None


def test_states_of_a_grant(org, advisor):
    given = grant(org, advisor, days=60)
    assert given.state() == "active"
    assert given.state(today() + timedelta(days=50)) == "ending"
    Consultant.objects.filter(pk=advisor.consultant.pk).update(is_active=False)
    given.refresh_from_db()
    assert given.state() == "suspended"
    services.end_access(given, reason=Grant.EndReason.CLOSED)
    assert given.state() == Grant.EndReason.CLOSED
    assert str(given).startswith("advisor (Harbor Advisory) @ Harbour Works")


# --- The organization's Consultants page ---------------------------------------------------------


def _form(**overrides):
    return {
        "consultant": "advisor",
        "level": WORK,
        "purpose": "Monthly review of what is exposed",
        "ends_on": (today() + timedelta(days=45)).isoformat(),
        **overrides,
    }


def test_an_administrator_lets_a_consultant_in_and_it_is_recorded(client, org, advisor):
    login(client, org.admin)
    page = reverse("consulting:grants", args=[org.slug])
    response = client.post(page, _form(consultant="ADVISOR@example.com"))
    assert response.status_code == 302
    given = Grant.objects.get(organization=org)
    assert (given.level, given.granted_by) == (WORK, org.admin)
    event = AuditEvent.objects.get(organization=org, action="consulting.access_granted")
    assert event.actor == org.admin
    assert event.details["consultant"] == "advisor"
    assert event.details["purpose"] == "Monthly review of what is exposed"
    assert event.details["level"] == WORK
    assert event.details["ends_on"] == given.ends_on.isoformat()
    response = client.get(page)
    assert b"Harbor Advisory" in response.content
    assert b"Read and work" in response.content
    assert b"Change or end" in response.content


@pytest.mark.parametrize(
    ("overrides", "field", "message"),
    [
        ({"consultant": "nobody"}, "consultant", "No consultant account matches"),
        ({"consultant": ""}, "consultant", "required"),
        ({"ends_on": "2000-01-01"}, "ends_on", "Choose today or a later day"),
        ({"ends_on": "2999-01-01"}, "ends_on", "At most 365 days"),
        ({"level": "owner"}, "level", "Select a valid choice"),
    ],
)
def test_the_grant_form_refuses(client, org, advisor, overrides, field, message):
    login(client, org.admin)
    response = client.post(reverse("consulting:grants", args=[org.slug]), _form(**overrides))
    assert response.status_code == 400
    assert message in str(response.context["form"].errors[field])
    assert not Grant.objects.exists()


def test_the_grant_form_refuses_a_member_a_second_grant_and_a_shared_address(
    org, advisor, make_user
):
    form = GrantForm(_form(consultant=org.analyst.username), organization=org)
    assert "No consultant account matches" in str(form.errors["consultant"])
    Membership.objects.create(user=advisor, organization=org, role=VIEWER)
    form = GrantForm(_form(), organization=org)
    assert "already a member" in str(form.errors["consultant"])
    Membership.objects.filter(user=advisor).delete()
    grant(org, advisor)
    assert "already has access" in str(GrantForm(_form(), organization=org).errors)
    # Two consultant accounts share an address: the address names neither.
    make_consultant(make_user, username="twin", email="advisor@example.com")
    assert services.find_consultant("advisor@example.com") is None
    assert services.find_consultant("  ") is None
    assert services.find_consultant("twin").user.username == "twin"


@override_settings(CONSULTANT_GRANT_MAX_DAYS=30)
def test_the_longest_grant_is_a_setting(org, advisor):
    form = GrantForm(_form(ends_on=(today() + timedelta(days=31)).isoformat()), organization=org)
    assert "At most 30 days" in str(form.errors["ends_on"])


def test_members_read_the_list_but_only_administrators_change_it(client, org, advisor):
    grant(org, advisor, by=org.admin)
    page = reverse("consulting:grants", args=[org.slug])
    login(client, org.viewer)
    response = client.get(page)
    assert response.status_code == 200
    assert b"Harbor Advisory" in response.content
    assert b"Let them in" not in response.content
    assert b"Only an administrator" in response.content
    assert client.post(page, _form()).status_code == 403
    given = Grant.objects.get()
    login(client, org.analyst)
    assert (
        client.get(reverse("consulting:grant_edit", args=[org.slug, given.pk])).status_code == 403
    )
    assert (
        client.post(reverse("consulting:grant_end", args=[org.slug, given.pk])).status_code == 403
    )


def test_a_consultant_never_sees_the_list_of_grants(client, org, advisor):
    grant(org, advisor, WORK)
    login(client, advisor)
    assert client.get(reverse("consulting:grants", args=[org.slug])).status_code == 404
    assert client.post(reverse("consulting:grants", args=[org.slug]), _form()).status_code == 404
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert reverse("consulting:grants", args=[org.slug]).encode() not in response.content
    # A member sees the menu item.
    login(client, org.viewer)
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert reverse("consulting:grants", args=[org.slug]).encode() in response.content


def test_an_administrator_changes_and_ends_a_grant(client, org, advisor):
    given = grant(org, advisor, READ, by=org.admin)
    login(client, org.admin)
    edit = reverse("consulting:grant_edit", args=[org.slug, given.pk])
    assert client.get(edit).status_code == 200
    new_end = today() + timedelta(days=120)
    response = client.post(
        edit, {"level": WORK, "purpose": given.purpose, "ends_on": new_end.isoformat()}
    )
    assert response.status_code == 302
    given.refresh_from_db()
    assert (given.level, given.ends_on) == (WORK, new_end)
    event = AuditEvent.objects.get(organization=org, action="consulting.access_changed")
    assert event.details["changes"] == {
        "level": [READ, WORK],
        "ends_on": [str(today() + timedelta(days=30)), str(new_end)],
    }
    # The same values again change nothing and record nothing.
    client.post(edit, {"level": WORK, "purpose": given.purpose, "ends_on": new_end.isoformat()})
    assert actions(org).count("consulting.access_changed") == 1
    # An invalid change is refused.
    assert client.post(edit, {"level": WORK, "purpose": "", "ends_on": "x"}).status_code == 400
    # A note longer than allowed is refused, and the grant stays.
    end = reverse("consulting:grant_end", args=[org.slug, given.pk])
    assert client.post(end, {"note": "x" * 301}).status_code == 302
    assert Grant.objects.open().filter(pk=given.pk).exists()
    response = client.post(end, {"note": "The engagement finished."}, follow=True)
    assert b"no longer sees" in response.content
    given.refresh_from_db()
    assert given.end_reason == Grant.EndReason.REVOKED
    assert given.ended_by == org.admin
    assert actions(org) == [
        "consulting.access_granted",
        "consulting.access_changed",
        "consulting.access_revoked",
    ]
    assert (
        b"The engagement finished."
        in client.get(reverse("consulting:grants", args=[org.slug])).content
    )
    # An ended grant cannot be changed or ended again.
    assert client.get(edit).status_code == 404
    assert client.post(end).status_code == 404
    assert audit_chain.verify(audit_chain.chain_for(org.pk)).ok


def test_an_administrator_of_another_organization_reaches_none_of_it(client, org, other, advisor):
    given = grant(org, advisor, by=org.admin)
    login(client, other.admin)
    assert client.get(reverse("consulting:grants", args=[org.slug])).status_code == 404
    # Its own pages, with this grant's id, find nothing.
    edit = reverse("consulting:grant_edit", args=[other.slug, given.pk])
    end = reverse("consulting:grant_end", args=[other.slug, given.pk])
    assert client.get(edit).status_code == 404
    assert client.post(end).status_code == 404
    given.refresh_from_db()
    assert given.ended_at is None
    assert actions(other) == []


def test_after_an_end_the_same_consultant_can_be_let_in_again(org, advisor):
    first = grant(org, advisor)
    Grant.objects.filter(pk=first.pk).update(ends_on=today() - timedelta(days=2))
    second = grant(org, advisor, WORK)  # the lapsed one is closed first
    first.refresh_from_db()
    assert first.end_reason == Grant.EndReason.EXPIRED
    assert second.is_active()
    assert actions(org) == [
        "consulting.access_granted",
        "consulting.access_expired",
        "consulting.access_granted",
    ]


# --- The daily check -----------------------------------------------------------------------------


def test_the_daily_check_closes_lapsed_grants_and_closed_accounts(org, other, advisor, make_user):
    lapsed = grant(org, advisor)
    Grant.objects.filter(pk=lapsed.pk).update(ends_on=today() - timedelta(days=1))
    closed_user = make_consultant(make_user, username="gone", firm="Gone Ltd")
    closed = grant(other, closed_user)
    type(closed_user).objects.filter(pk=closed_user.pk).update(is_active=False)
    kept = grant(other, advisor)
    assert tasks.close_lapsed_grants() == "1 grants past their end date, 1 of closed accounts"
    assert tasks.close_lapsed_grants() == "0 grants past their end date, 0 of closed accounts"
    for item, reason in ((lapsed, "expired"), (closed, "closed")):
        item.refresh_from_db()
        assert item.end_reason == reason
        assert item.ended_by is None
    kept.refresh_from_db()
    assert kept.ended_at is None
    # Each end is in the chain of the organization it opened, by the platform.
    assert actions(org) == ["consulting.access_granted", "consulting.access_expired"]
    assert actions(other) == [
        "consulting.access_granted",
        "consulting.access_granted",
        "consulting.access_closed",
    ]
    assert AuditEvent.objects.get(action="consulting.access_closed").actor is None
    beat = {entry["task"] for entry in CELERY_BEAT_SCHEDULE.values()}
    assert "consulting.close_lapsed_grants" in beat


def test_closing_a_consultant_in_the_admin_ends_every_grant_at_once(
    rf, org, other, advisor, make_user
):
    grant(org, advisor)
    grant(other, advisor)
    operator = make_user(username="operator", is_staff=True, is_superuser=True)
    request = rf.post("/admin/")
    request.user = operator
    consultant = advisor.consultant
    consultant.is_active = False
    admin_site._registry[Consultant].save_model(request, consultant, None, True)
    assert not Grant.objects.open().exists()
    for organization in (org, other):
        assert actions(organization)[-1] == "consulting.access_closed"
    event = AuditEvent.objects.get(action="consulting.consultant_saved")
    assert event.organization is None
    assert event.details == {
        "consultant": "advisor",
        "firm": "Harbor Advisory",
        "is_active": False,
        "created": False,
    }
    # Grants are read only in the admin: they change on each organization's page.
    grant_admin = admin_site._registry[Grant]
    assert not grant_admin.has_add_permission(request)
    assert not grant_admin.has_change_permission(request)
    assert not grant_admin.has_delete_permission(request)


# --- The portfolio -------------------------------------------------------------------------------


@pytest.fixture
def portfolio(org, other, advisor, make_org):
    """``org``: two Immediate problems, one Urgent one late, one fixed on time and one fixed
    late. ``other``: nothing open. A third organization that did not let the consultant in has
    problems of its own."""
    make_finding(org, Finding.Priority.IMMEDIATE)
    make_finding(org, Finding.Priority.IMMEDIATE, due_in=2)
    make_finding(org, Finding.Priority.URGENT, due_in=-3)
    on_time = make_finding(
        org, Finding.Priority.PLANNED, status=Finding.Status.RESOLVED, due_in=-5, resolved_ago=10
    )
    late = make_finding(
        org, Finding.Priority.PLANNED, status=Finding.Status.RESOLVED, due_in=-20, resolved_ago=1
    )
    assert on_time.resolved_at <= on_time.due_at
    assert late.resolved_at > late.due_at
    stranger = make_org(name="Unrelated Port Authority")
    stranger.network = verified_scope(stranger, "203.0.113.0/24")
    make_finding(stranger, Finding.Priority.IMMEDIATE)
    grant(org, advisor, WORK, days=10)
    grant(other, advisor, READ, days=200)
    return org, other, stranger


def test_the_portfolio_shows_each_organization_from_its_own_data(client, advisor, portfolio):
    org, other, _stranger = portfolio
    rows = services.portfolio(advisor)
    assert [row["organization"] for row in rows] == [org, other]
    first, second = rows
    assert (first["immediate"], first["urgent"], first["open"]) == (2, 1, 3)
    assert (first["overdue"], first["fixed"], first["on_time"]) == (1, 2, 1)
    assert first["on_time_percent"] == 50
    for row in rows:
        organization = row["organization"]
        active = visible_findings(organization).filter(status__in=Finding.ACTIVE_STATUSES)
        assert row["open"] == active.count()
        assert row["overdue"] == deadline_counts(organization)["overdue"]
        assert row["due_soon"] == deadline_counts(organization)["due_soon"]
        assert row["score"] == reports.score(organization)["score"]
    assert (second["open"], second["fixed"], second["on_time_percent"]) == (0, 0, None)
    assert first["ending_soon"]
    assert not second["ending_soon"]
    login(client, advisor)
    response = client.get(reverse("portfolio"))
    assert response.status_code == 200
    content = response.content.decode()
    assert "Harbour Works" in content
    assert "Quayside Freight" in content
    assert "Unrelated Port Authority" not in content
    assert "Access ending soon" in content
    assert "1 late" in content
    assert "1 of 2 fixed by the deadline" in content


def test_the_portfolio_sorts(advisor, portfolio):
    org, other, _ = portfolio

    def order(sort):
        return [row["organization"] for row in services.portfolio(advisor, sort=sort)]

    assert order("attention") == [org, other]
    assert order("late") == [org, other]
    assert order("name") == [org, other]
    assert order("score")[0] == min(
        (org, other), key=lambda organization: reports.score(organization)["score"]
    )
    assert order("anything") == order("attention")


def test_the_portfolio_follows_the_score_history(advisor, portfolio):
    org, _, _ = portfolio
    on = today()
    for weeks, value in ((8, 70), (5, 60), (2, 50)):
        ScoreSnapshot.objects.create(
            organization=org, day=on - timedelta(weeks=weeks), score=value, exposure_score=value
        )
    row = services.organization_row(Grant.objects.get(organization=org))
    # Today against the latest score recorded 30 days ago or before: five weeks ago.
    assert row["score_then"] == 60
    assert row["score_since"] == on - timedelta(weeks=5)
    assert row["score_change"] == row["score"] - 60
    assert row["points"] == [70, 60, 50, row["score"]]
    assert row["sparkline"]


def test_the_portfolio_is_only_for_consultants(client, org, advisor):
    login(client, org.admin)
    assert client.get(reverse("portfolio")).status_code == 404
    login(client, advisor)
    response = client.get(reverse("portfolio"), {"sort": "nonsense"})
    assert response.status_code == 200
    assert b"No organization has let you in yet" in response.content
    assert b"advisor" in response.content
    assert client.post(reverse("portfolio")).status_code == 405
    Consultant.objects.filter(user=advisor).update(is_active=False)
    assert client.get(reverse("portfolio")).status_code == 404
    client.logout()
    assert client.get(reverse("portfolio")).status_code == 302


def test_another_consultant_sees_none_of_it(client, make_user, advisor, portfolio):
    org, other, _ = portfolio
    rival = make_consultant(make_user, username="rival", firm="Rival Advisory")
    assert services.portfolio(rival) == []
    login(client, rival)
    response = client.get(reverse("portfolio"))
    assert b"Harbour Works" not in response.content
    for organization in (org, other):
        assert client.get(reverse("orgs:dashboard", args=[organization.slug])).status_code == 404


# --- Where a consultant finds their organizations ----------------------------------------------


def test_the_header_and_the_list_show_the_organizations_a_consultant_advises(
    client, org, other, advisor
):
    grant(org, advisor, WORK)
    login(client, advisor)
    response = client.get(reverse("orgs:list"))
    content = response.content.decode()
    assert "Organizations you advise" in content
    assert "Harbour Works" in content
    assert "Quayside Freight" not in content
    assert reverse("portfolio") in content
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert "as a consultant" in response.content.decode()
    request = RequestFactory().get("/")
    request.user = advisor
    assert [o.pk for o in navigation.my_organizations(request)] == [org.pk]
    assert navigation.is_consultant(request)
    request.user = org.admin
    assert not navigation.is_consultant(request)


def test_the_consultant_with_no_grant_is_told_how_to_get_one(client, advisor):
    login(client, advisor)
    response = client.get(reverse("orgs:list"))
    assert b"Organizations you advise" not in response.content
    assert b"No organization has let you in yet" in response.content


def test_what_a_consultant_does_is_marked_in_the_activity_record(client, org, advisor):
    grant(org, advisor, WORK)
    finding = make_finding(org, Finding.Priority.URGENT)
    step = PlanStep.objects.create(finding=finding, order=1, title="Close the port")
    login(client, advisor)
    client.post(reverse("remediation:step_toggle", args=[org.slug, finding.pk, step.pk]))
    event = AuditEvent.objects.filter(organization=org, actor=advisor).get()
    assert event.details["consultant"] is True
    login(client, org.admin)
    response = client.get(reverse("reports:audit", args=[org.slug]))
    assert b"Done through a consultant grant" in response.content


# --- Training data and local mode ----------------------------------------------------------------


def test_the_training_history_is_recorded_once_and_follows_the_score_formula(make_user):
    make_user(username="trainer")
    for scenario in ("logistics", "water"):
        call_command(
            "load_training_data", username="trainer", scenario=scenario, stdout=io.StringIO()
        )
    logistics = Organization.objects.get(name=DEFAULT_NAMES["logistics"])
    water = Organization.objects.get(name=DEFAULT_NAMES["water"])
    for organization in (logistics, water):
        assert training.record_training_scores(organization) == training.WEEKS
        assert training.record_training_scores(organization) == 0  # once
        snapshots = list(ScoreSnapshot.objects.filter(organization=organization).order_by("day"))
        assert len(snapshots) == training.WEEKS
        assert snapshots[-1].day == today() - timedelta(weeks=1)
        for snapshot in snapshots:
            counts = snapshot.open_findings
            exposure = max(0, 100 - sum(reports.PENALTY[k] * counts[k] for k in reports.PENALTY))
            assert snapshot.exposure_score == exposure
            parts = {
                "exposure": exposure,
                "posture": snapshot.posture_score,
                "detection": snapshot.detection_score,
            }
            assert snapshot.score == training._overall(parts)

    def history(org):
        return [s.score for s in ScoreSnapshot.objects.filter(organization=org).order_by("day")]

    assert history(logistics)[0] < history(logistics)[-1]  # it improved
    assert history(water)[0] > history(water)[-1]  # it slipped


def test_training_grants_are_given_once_and_recorded(make_user):
    trainer = make_user(username="trainer")
    for scenario in ("logistics", "water"):
        call_command(
            "load_training_data", username="trainer", scenario=scenario, stdout=io.StringIO()
        )
    organizations = list(Organization.objects.order_by("name"))
    consultant = local_mode.ensure_local_consultant()
    assert training.record_training_grants(consultant, organizations, granted_by=trainer) == 2
    assert training.record_training_grants(consultant, organizations, granted_by=trainer) == 0
    levels = dict(Grant.objects.values_list("organization__name", "level"))
    assert levels == {DEFAULT_NAMES["logistics"]: WORK, DEFAULT_NAMES["water"]: READ}
    for organization in organizations:
        assert actions(organization) == ["consulting.access_granted"]
    assert not consultant.has_usable_password()
    assert not (consultant.is_staff)
    assert not (consultant.is_superuser)
    assert not Membership.objects.filter(user=consultant).exists()


def test_local_mode_starts_with_the_consultant_and_its_grants():
    local_mode.prepare()
    consultant = Consultant.objects.get(user__username="local-consultant")
    assert consultant.firm == local_mode.LOCAL_CONSULTANT_FIRM
    assert Grant.objects.active().filter(consultant=consultant).count() == 2
    assert ScoreSnapshot.objects.filter(day__lt=today() - timedelta(days=30)).exists()
    local_mode.prepare()  # a second start adds nothing
    assert Grant.objects.count() == 2


@local
def test_local_mode_switches_to_the_consultant_and_back(client):
    local_mode.prepare()
    client.get(reverse("orgs:list"))
    response = client.post(reverse("local_switch"), {"username": "local-consultant"})
    assert response["Location"] == reverse("portfolio")
    response = client.get(reverse("portfolio"))
    assert response.wsgi_request.user.username == "local-consultant"
    content = response.content.decode()
    assert DEFAULT_NAMES["logistics"] in content
    assert DEFAULT_NAMES["water"] in content
    assert "Act as Local admin" in content
    assert "Act as Second admin" not in content
    response = client.post(reverse("local_switch"), {"username": "local-admin"})
    assert client.get(reverse("orgs:list")).wsgi_request.user.username == "local-admin"
    assert local_mode.switch_targets(None) == []
    assert local_mode.switch_targets(type("Someone", (), {"username": "someone"})()) == []
