import pytest
from django.core.exceptions import PermissionDenied
from django.urls import reverse

from orgs.access import get_membership
from orgs.models import Membership, Organization

pytestmark = pytest.mark.django_db


def test_non_members_get_404_not_403(client, member, make_user, make_org):
    outsider = make_user()
    _, org, _ = member()
    client.force_login(outsider)
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert response.status_code == 404


def test_members_see_their_dashboard(client, member):
    user, org, _ = member(role=Membership.Role.VIEWER, name="Lakeside Water")
    client.force_login(user)
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert response.status_code == 200
    assert b"Lakeside Water" in response.content


def test_list_shows_only_own_organizations(client, member, make_org):
    user, _org, _ = member(name="Mine")
    make_org(name="Someone Else")
    client.force_login(user)
    content = client.get(reverse("orgs:list")).content
    assert b"Mine" in content
    assert b"Someone Else" not in content


def test_role_ranking(member):
    user, org, membership = member(role=Membership.Role.ANALYST)
    assert membership.has_role(Membership.Role.VIEWER)
    assert membership.has_role(Membership.Role.ANALYST)
    assert not membership.has_role(Membership.Role.ADMIN)
    with pytest.raises(PermissionDenied):
        get_membership(user, org.slug, Membership.Role.ADMIN)


def test_life_safety_sectors(make_org):
    assert make_org(sector=Organization.Sector.WATER).is_life_safety_sector
    assert not make_org(sector=Organization.Sector.EDUCATION).is_life_safety_sector
