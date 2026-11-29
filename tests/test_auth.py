import pytest
from django.urls import reverse

from core.models import AuditEvent
from tests.conftest import PASSWORD

pytestmark = pytest.mark.django_db


def test_organization_pages_require_login(client):
    response = client.get(reverse("orgs:list"))
    assert response.status_code == 302
    assert reverse("login") in response["Location"]


def test_successful_login_is_audited(client, make_user):
    user = make_user(username="operator")
    response = client.post(reverse("login"), {"username": "operator", "password": PASSWORD})
    assert response.status_code == 302
    event = AuditEvent.objects.get(action="auth.login")
    assert event.actor == user
    assert event.ip_address == "127.0.0.1"


def test_failed_login_stores_only_a_username_hash(client, make_user):
    make_user(username="operator")
    client.post(reverse("login"), {"username": "operator", "password": "wrong-password"})
    event = AuditEvent.objects.get(action="auth.login_failed")
    assert "operator" not in str(event.details)
    assert len(event.details["username_sha256"]) == 16


def test_login_is_rate_limited(client, make_user, settings):
    settings.LOGIN_RATE_LIMIT = 3
    make_user(username="operator")
    statuses = [
        client.post(reverse("login"), {"username": "operator", "password": "nope"}).status_code
        for _ in range(4)
    ]
    assert statuses[:3] == [200, 200, 200]
    assert statuses[3] == 429
    assert AuditEvent.objects.filter(action="auth.login_rate_limited").exists()


def test_logout_requires_post(client, make_user):
    make_user(username="operator")
    client.login(username="operator", password=PASSWORD)
    assert client.get(reverse("logout")).status_code == 405
    assert client.post(reverse("logout")).status_code == 302
    assert AuditEvent.objects.filter(action="auth.logout").exists()
