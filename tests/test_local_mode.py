"""Local mode: one person on their own computer, without signing in (development only)."""

import threading

import pytest
from django.conf import settings as django_settings
from django.contrib.auth import get_user_model
from django.core.checks import run_checks
from django.core.management import CommandError, call_command
from django.core.management.commands.runserver import Command as RunserverCommand
from django.test import override_settings
from django.urls import reverse

from core import background, local_mode
from inventory.models import DiscoveryRun
from orgs.models import Membership, Organization
from validation.models import TestRun

pytestmark = pytest.mark.django_db

AUTH = "django.contrib.auth.middleware.AuthenticationMiddleware"
MIDDLEWARE = list(django_settings.MIDDLEWARE)
MIDDLEWARE.insert(MIDDLEWARE.index(AUTH) + 1, "core.local_mode.LocalModeMiddleware")
local = override_settings(LOCAL_MODE=True, MIDDLEWARE=MIDDLEWARE)


@local
def test_requests_from_this_computer_are_served_as_the_local_administrator(client, make_org):
    org = make_org(name="Harbour Works")
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert response.status_code == 200
    user = response.wsgi_request.user
    assert user.username == "local-admin"
    assert not user.has_usable_password()
    assert user.is_staff
    assert user.is_superuser
    assert Membership.objects.get(user=user, organization=org).role == Membership.Role.ADMIN
    # Both local administrators exist, so steps that need a second person can be done.
    assert get_user_model().objects.filter(username="local-admin-2").exists()
    assert b"Act as Second admin" in response.content
    assert b"Sign out" not in response.content


@local
def test_requests_from_another_computer_are_refused(client):
    response = client.get(reverse("orgs:list"), REMOTE_ADDR="192.168.1.20")
    assert response.status_code == 403
    assert not get_user_model().objects.exists()


@local
def test_switching_to_the_second_administrator(client, make_org):
    org = make_org()
    client.get(reverse("orgs:list"))
    next_url = reverse("orgs:dashboard", args=[org.slug])
    response = client.post(reverse("local_switch"), {"username": "local-admin-2", "next": next_url})
    assert response.status_code == 302
    assert response["Location"] == next_url
    assert client.get(next_url).wsgi_request.user.username == "local-admin-2"
    # Only the two local accounts, only by POST, and never to another site.
    assert client.post(reverse("local_switch"), {"username": "admin"}).status_code == 404
    assert client.get(reverse("local_switch")).status_code == 405
    response = client.post(
        reverse("local_switch"), {"username": "local-admin", "next": "https://example.org/"}
    )
    assert response["Location"] == reverse("orgs:list")


def test_the_switch_does_not_exist_outside_local_mode(client, make_user):
    client.force_login(make_user())
    assert client.post(reverse("local_switch"), {"username": "local-admin"}).status_code == 404
    assert not get_user_model().objects.filter(username="local-admin").exists()


def test_without_local_mode_pages_still_need_a_sign_in(client, make_org):
    org = make_org()
    response = client.get(reverse("orgs:dashboard", args=[org.slug]))
    assert response.status_code == 302
    assert reverse("login") in response["Location"]


def test_prepare_loads_training_data_once_and_stops_interrupted_jobs():
    users = local_mode.prepare()
    assert [user.username for user in users] == ["local-admin", "local-admin-2"]
    slugs = set(Organization.objects.values_list("slug", flat=True))
    assert slugs == {"saltmarsh-logistics-training", "riverside-water-utility-training"}
    for user in users:
        assert user.memberships.filter(role=Membership.Role.ADMIN).count() == 2

    org = Organization.objects.get(slug="saltmarsh-logistics-training")
    scope = org.scopes.first()
    run = TestRun.objects.create(organization=org, scope=scope, level=1)
    discovery = DiscoveryRun.objects.create(organization=org, scope=scope)
    local_mode.prepare()  # a second start: no new data, interrupted jobs closed
    assert Organization.objects.count() == 2
    run.refresh_from_db()
    discovery.refresh_from_db()
    assert run.status == TestRun.Status.STOPPED
    assert "Interrupted" in run.summary
    assert discovery.finished_at is not None


def test_runlocal_refuses_without_local_mode_or_on_a_public_address(monkeypatch, settings):
    started = []
    monkeypatch.setattr(local_mode, "prepare", lambda **_: started.append("prepare"))
    monkeypatch.setattr(local_mode, "start_schedule", lambda: started.append("schedule"))
    monkeypatch.setattr(local_mode, "start_tutorial", lambda **_: started.append("tutorial"))
    monkeypatch.setattr(RunserverCommand, "run", lambda self, **options: started.append("serve"))
    with pytest.raises(CommandError, match="LOCAL_MODE"):
        call_command("runlocal", "127.0.0.1:8765", use_reloader=False)
    settings.LOCAL_MODE = True
    with pytest.raises(CommandError, match="this computer only"):
        call_command("runlocal", "0.0.0.0:8765", use_reloader=False)
    assert started == []
    call_command("runlocal", "127.0.0.1:8765", use_reloader=False)
    assert started == ["prepare", "schedule", "tutorial", "serve"]


def test_deploy_checks_flag_local_mode(settings):
    settings.LOCAL_MODE = True
    errors = [message.id for message in run_checks(include_deployment_checks=True)]
    assert "core.E001" in errors
    settings.LOCAL_MODE = False
    errors = [message.id for message in run_checks(include_deployment_checks=True)]
    assert "core.E001" not in errors


def test_the_local_schedule_runs_daily_jobs_at_once_and_weekly_ones_later(monkeypatch, settings):
    from config.celery import app

    calls = []
    app.loader.import_default_modules()
    monkeypatch.setitem(app.tasks, "test.daily", lambda: calls.append("daily"))
    monkeypatch.setitem(app.tasks, "test.weekly", lambda: calls.append("weekly"))

    def boom():
        raise RuntimeError("feed down")

    monkeypatch.setitem(app.tasks, "test.broken", boom)
    settings.CELERY_BEAT_SCHEDULE = {
        "broken": {"task": "test.broken", "schedule": 3600},
        "daily": {"task": "test.daily", "schedule": 86400},
        "weekly": {"task": "test.weekly", "schedule": 7 * 86400},
    }
    last = {}
    # A failing job is logged and does not stop the others.
    assert local_mode.run_due_jobs(last, now=0, started=0) == ["broken", "daily"]
    assert local_mode.run_due_jobs(last, now=60, started=0) == []
    assert local_mode.run_due_jobs(last, now=86400, started=0) == ["broken", "daily"]
    assert local_mode.run_due_jobs(last, now=7 * 86400, started=0) == [
        "broken",
        "daily",
        "weekly",
    ]
    assert calls == ["daily", "daily", "daily", "weekly"]


def test_background_jobs_run_in_a_thread_without_a_broker(settings):
    settings.TASKS_IN_THREADS = True
    seen, done = [], threading.Event()

    class Task:
        name = "test.task"

        def __call__(self, value):
            seen.append((value, threading.current_thread() is not threading.main_thread()))
            done.set()

        def delay(self, *args):
            raise AssertionError("no broker in this mode")

    background.start(Task(), 5)
    assert done.wait(5)
    assert seen == [(5, True)]

    settings.TASKS_IN_THREADS = False
    queued = []

    class Queued:
        name = "test.queued"

        def delay(self, *args):
            queued.append(args)

    background.start(Queued(), 1, 2)
    assert queued == [(1, 2)]


@local
def test_signed_in_people_go_straight_to_their_organizations(client):
    response = client.get(reverse("home"))
    assert response.status_code == 302
    assert response["Location"] == reverse("orgs:list")


def test_signed_out_visitors_see_the_home_page(client):
    response = client.get(reverse("home"))
    assert response.status_code == 200
    assert b"Sign in" in response.content


def test_the_sidebar_shows_only_inside_an_organization_you_belong_to(client, member, make_org):
    user, org, _ = member()
    other = make_org(name="Hidden Harbour")
    client.force_login(user)
    page = client.get(reverse("remediation:list", args=[org.slug])).content.decode()
    assert 'class="sidebar"' in page
    assert f'href="{reverse("remediation:list", args=[org.slug])}" aria-current="page"' in page
    missing = client.get(reverse("orgs:dashboard", args=[other.slug]))
    assert missing.status_code == 404
    body = missing.content.decode()
    assert 'class="sidebar"' not in body
    assert "Hidden Harbour" not in body
    assert other.slug not in body


def test_an_empty_dashboard_says_so(client, member):
    user, org, _ = member()
    client.force_login(user)
    page = client.get(reverse("orgs:dashboard", args=[org.slug])).content.decode()
    assert "Fix these first" in page
    assert "Nothing to fix right now." in page
    assert "Security score" in page
    assert "No test has run yet." in page


def test_runlocal_serves_the_tutorial_on_this_computer(settings):
    import socket
    import urllib.request

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    settings.TUTORIAL_URL = f"http://localhost:{port}/"
    assert local_mode.start_tutorial() is not None
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as response:
        assert response.status == 200
        assert b"Breakwater" in response.read()
    # A port already in use (the tutorial running on its own) is left alone.
    assert local_mode.start_tutorial() is None


def test_the_tutorial_is_not_served_for_another_host(settings):
    settings.TUTORIAL_URL = "https://learn.example.org/"
    assert local_mode.start_tutorial() is None
    settings.TUTORIAL_URL = ""
    assert local_mode.start_tutorial() is None
