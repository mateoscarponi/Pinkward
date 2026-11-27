import os
from pathlib import Path

import pytest
from django.core.exceptions import ImproperlyConfigured

from config.env import database_from_url, env_bool, env_int, env_list, env_str, load_dotenv

BASE = Path("/srv/app")


def test_postgres_url_is_parsed():
    db = database_from_url("postgres://app:p%40ss@db.internal:5432/exposure", BASE)
    assert db["ENGINE"] == "django.db.backends.postgresql"
    assert (db["NAME"], db["USER"], db["PASSWORD"]) == ("exposure", "app", "p@ss")
    assert (db["HOST"], db["PORT"]) == ("db.internal", "5432")


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("sqlite:///:memory:", ":memory:"),
        ("sqlite:///db.sqlite3", str(BASE / "db.sqlite3")),
        ("sqlite:////var/lib/app/db.sqlite3", "/var/lib/app/db.sqlite3"),
    ],
)
def test_sqlite_urls(url, expected):
    assert database_from_url(url, BASE)["NAME"] == expected


def test_unknown_scheme_is_rejected():
    with pytest.raises(ImproperlyConfigured):
        database_from_url("mysql://user@host/db", BASE)


def test_env_helpers(monkeypatch):
    monkeypatch.setenv("X_BOOL", "yes")
    monkeypatch.setenv("X_INT", "42")
    monkeypatch.setenv("X_LIST", "a, b,,c")
    assert env_bool("X_BOOL") is True
    assert env_int("X_INT", 1) == 42
    assert env_list("X_LIST") == ["a", "b", "c"]
    assert env_str("X_MISSING", "fallback") == "fallback"


def test_invalid_values_fail_loudly(monkeypatch):
    monkeypatch.setenv("X_BOOL", "maybe")
    monkeypatch.setenv("X_INT", "ten")
    with pytest.raises(ImproperlyConfigured):
        env_bool("X_BOOL")
    with pytest.raises(ImproperlyConfigured):
        env_int("X_INT", 1)
    with pytest.raises(ImproperlyConfigured):
        env_str("X_REQUIRED_MISSING", required=True)


def test_dotenv_never_overrides_existing_variables(tmp_path, monkeypatch):
    dotenv = tmp_path / ".env"
    dotenv.write_text('# comment\nX_KEEP=from-file\nX_NEW="quoted value"\ninvalid line\n')
    monkeypatch.setenv("X_KEEP", "from-environment")
    monkeypatch.delenv("X_NEW", raising=False)
    load_dotenv(dotenv)
    assert os.environ["X_KEEP"] == "from-environment"
    assert os.environ["X_NEW"] == "quoted value"
    monkeypatch.delenv("X_NEW")
