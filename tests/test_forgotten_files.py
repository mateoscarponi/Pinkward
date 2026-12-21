"""Files left on a web site: recognised by their first bytes, and nothing they say is kept."""

# ruff: noqa: F811  (fixtures from test_validation)
import json

import pytest
from django.core import serializers

from remediation.models import Finding
from tests.test_validation import (  # noqa: F401
    FakeSocket,
    _service,
    http,
    network,
    new_run,
    org_setup,
    sign,
)
from validation import engine, files, probes
from validation.egress import EgressGuard
from validation.models import Level

pytestmark = pytest.mark.django_db

SECRET = "wJalrXUtnFEMI-not-a-real-key"
ENV = f"# settings\nAPP_ENV=production\nAWS_SECRET_ACCESS_KEY={SECRET}\n".encode()
BY_PATH = {item.path: item for item in files.FILES}


def answer(body, status=200, **headers):
    return probes.HttpResponse(status, {k.replace("_", "-"): v for k, v in headers.items()}, body)


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/.env", ENV),
        ("/.env", b"DB_PASSWORD=x"),
        ("/.git/HEAD", b"ref: refs/heads/main\n"),
        ("/backup.zip", b"PK\x03\x04rest"),
        ("/backup.sql", b"-- MySQL dump 10.13  Distrib 8.0\n"),
        ("/dump.sql", b"--\n-- PostgreSQL database dump\n--\n"),
        ("/wp-config.php.bak", b"<?php\ndefine('DB_NAME', 'x');"),
        ("/phpinfo.php", b"<html><head><title>PHP 8.3 - phpinfo()</title>"),
        ("/.DS_Store", b"\x00\x00\x00\x01Bud1\x00"),
    ],
)
def test_each_file_is_recognised(path, body):
    item = BY_PATH[path]
    assert item.is_in(answer(body))
    assert item.is_in(answer(body, 206))
    assert item.is_in(answer(b"1f\r\n" + body, transfer_encoding="chunked"))
    assert not item.is_in(answer(body, 403))
    assert not item.is_in(answer(b"<!doctype html><html><title>Welcome</title>"))


def test_ordinary_text_is_not_a_settings_file():
    env = BY_PATH["/.env"]
    assert not env.is_in(answer(b"Not found: PASSWORD"))
    assert not env.is_in(answer(ENV, content_type="text/html; charset=utf-8"))
    assert not env.is_in(answer(b"{}"))


class Site(FakeSocket):
    """A web server with some files; everything else is 404."""

    def __init__(self, published, log):
        super().__init__()
        self.published, self.log = published, log

    def sendall(self, data):
        path = data.split(b" ", 2)[1].decode()
        self.log.append(path)
        body = self.published.get(path)
        self.reply = http(404) if body is None else http(206, body)


def test_a_run_reports_the_file_and_keeps_nothing_it_says(org_setup, network, caplog):
    admin, org, scope, _ = org_setup
    services = network[0]
    _service(org, scope, "192.0.2.10", 80)
    log = []
    services[("192.0.2.10", 80)] = lambda: Site({"/.env": ENV}, log)
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    run = engine.start_run(scope, user=admin)
    engine.execute_run(run, sleep=lambda _: None)

    finding = Finding.objects.get(organization=org, fingerprint_id="published-secrets")
    assert finding.priority == "immediate"
    assert "(.env)" in finding.asset.observations.latest("pk").banner_excerpt
    # Each path once, and one impossible name to tell a site that says yes to anything.
    asked = [path for path in log if path != "/"]
    assert len(asked) == len(set(asked))
    assert len([path for path in asked if "pinkward-" in path]) == 1

    from django.apps import apps

    stored = "".join(
        serializers.serialize("json", model.objects.all())
        for model in apps.get_models()
        if model._meta.managed
    )
    assert SECRET not in stored
    assert "AWS_SECRET" not in stored
    assert SECRET not in caplog.text
    assert json.dumps(finding.decision)


def test_the_retest_closes_it_only_when_the_file_is_gone(org_setup, network):
    admin, org, scope, _ = org_setup
    services = network[0]
    _service(org, scope, "192.0.2.10", 80)
    published = {"/.env": ENV}
    services[("192.0.2.10", 80)] = lambda: Site(published, [])
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    run = engine.start_run(scope, user=admin)
    engine.execute_run(run, sleep=lambda _: None)
    finding = Finding.objects.get(organization=org, fingerprint_id="published-secrets")
    assert engine.retest(finding, user=admin)[1] is engine.RetestResult.PRESENT
    published.clear()
    assert engine.retest(finding, user=admin)[1] is engine.RetestResult.FIXED


def test_only_the_first_bytes_are_asked_for(org_setup, network):
    admin, _, scope, _ = org_setup
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    sockets = []

    def serve():
        sockets.append(FakeSocket(http(404)))
        return sockets[-1]

    network[0][("192.0.2.10", 80)] = serve
    guard = EgressGuard(new_run(scope, admin))
    probes.CHECKS_BY_FINGERPRINT["published-secrets"][0](guard, "192.0.2.10", 80)
    assert b"Range: bytes=0-1023" in sockets[0].sent
