"""Production settings must be secure by default and refuse insecure configurations."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PRODUCTION = {
    "DJANGO_ENV": "production",
    "DJANGO_SECRET_KEY": "k3y-for-tests-only-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    "DJANGO_ALLOWED_HOSTS": "exposure.example.org",
    "DATABASE_URL": "sqlite:///:memory:",
}

pytestmark = pytest.mark.slow


def run_manage(*args: str, **overrides: str | None) -> subprocess.CompletedProcess:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("DJANGO_", "DATABASE_URL", "REDIS_URL"))
    }
    env.update(PRODUCTION)
    env.update({"DJANGO_SETTINGS_MODULE": "config.settings", "DJANGO_READ_DOTENV": "false"})
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return subprocess.run(  # noqa: S603 - fixed arguments, test helper
        [sys.executable, "manage.py", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )


def test_deploy_checks_pass_with_production_defaults():
    result = run_manage("check", "--deploy", "--fail-level", "WARNING")
    assert result.returncode == 0, result.stdout + result.stderr


def test_missing_secret_key_is_fatal():
    result = run_manage("check", DJANGO_SECRET_KEY=None)
    assert result.returncode != 0
    assert "DJANGO_SECRET_KEY" in result.stderr


def test_debug_is_refused_in_production():
    result = run_manage("check", DJANGO_DEBUG="true")
    assert result.returncode != 0
    assert "DJANGO_DEBUG" in result.stderr


def test_wildcard_hosts_are_refused():
    result = run_manage("check", DJANGO_ALLOWED_HOSTS="*")
    assert result.returncode != 0
    assert "Wildcard" in result.stderr


def test_short_secret_key_is_refused_in_production():
    result = run_manage("check", DJANGO_SECRET_KEY="too-short")
    assert result.returncode != 0
