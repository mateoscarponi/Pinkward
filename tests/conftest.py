import ipaddress
import socket

import pytest
from django.contrib.auth import get_user_model
from django.core.cache import cache

from orgs.models import Membership, Organization
from posture import checks

PASSWORD = "correct horse battery staple"
_LOCAL_NAMES = {"localhost", "localhost.localdomain"}


def _is_local(host) -> bool:
    if isinstance(host, bytes):
        host = host.decode("ascii", "ignore")
    host = str(host or "").strip("[]").split("%")[0].lower()
    if host in _LOCAL_NAMES or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_literal(host) -> bool:
    try:
        ipaddress.ip_address(str(host).strip("[]").split("%")[0])
    except ValueError:
        return False
    return True


@pytest.fixture(autouse=True)
def no_internet(monkeypatch):
    """No test reaches past this computer: every outside answer is a recording or a fake, and
    nothing asks real DNS servers or real services. Loopback stays open for local listeners."""
    attempts = []

    def refuse(what, target):
        attempts.append(f"{what} {target!r}")
        raise OSError(f"tests may not reach {target!r}")

    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_sendto = socket.socket.sendto
    real_getaddrinfo = socket.getaddrinfo

    def connect(sock, address):
        if isinstance(address, tuple) and not _is_local(address[0]):
            refuse("connect", address)
        return real_connect(sock, address)

    def connect_ex(sock, address):
        if isinstance(address, tuple) and not _is_local(address[0]):
            refuse("connect", address)
        return real_connect_ex(sock, address)

    def sendto(sock, data, *args):
        address = args[-1] if args else None
        if isinstance(address, tuple) and not _is_local(address[0]):
            refuse("sendto", address)
        return real_sendto(sock, data, *args)

    def getaddrinfo(host, *args, **kwargs):
        if host is not None and not _is_local(host) and not _is_literal(host):
            refuse("name lookup", host)
        return real_getaddrinfo(host, *args, **kwargs)

    def local_only(name, real):
        # This computer's own name stays allowed: e-mail headers (Message-ID) ask for it.
        def lookup(host, *args, **kwargs):
            if not _is_local(host) and host != own_name:
                refuse(name, host)
            return real(host, *args, **kwargs)

        return lookup

    own_name = socket.gethostname()
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", sendto)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket, "gethostbyname", local_only("name lookup", socket.gethostbyname))
    monkeypatch.setattr(socket, "gethostbyaddr", local_only("reverse lookup", socket.gethostbyaddr))
    yield attempts  # a test of the barrier itself empties it
    assert not attempts, f"the test tried to reach the network: {attempts[:5]}"


@pytest.fixture(autouse=True)
def _isolated_cache():
    """Rate-limit counters live in the cache; never let them leak between tests."""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture(autouse=True)
def _no_registry(monkeypatch):
    """The posture checks ask the domain's registry; a test that wants an answer passes its own."""
    monkeypatch.setitem(checks.run_domain_checks.__kwdefaults__, "dates", lambda domain: None)


@pytest.fixture
def make_user(db):
    counter = {"n": 0}

    def _make(username=None, password=PASSWORD, **extra):
        counter["n"] += 1
        username = username or f"user{counter['n']}"
        return get_user_model().objects.create_user(username=username, password=password, **extra)

    return _make


@pytest.fixture
def make_org(db):
    counter = {"n": 0}

    def _make(name=None, **extra):
        counter["n"] += 1
        name = name or f"Organization {counter['n']}"
        slug = extra.pop("slug", None) or name.lower().replace(" ", "-")
        return Organization.objects.create(name=name, slug=slug, **extra)

    return _make


@pytest.fixture
def member(make_user, make_org):
    """Create a user who belongs to an organization. Returns ``(user, org, membership)``."""

    def _member(role=Membership.Role.ADMIN, user=None, org=None, **org_extra):
        user = user or make_user()
        org = org or make_org(**org_extra)
        membership = Membership.objects.create(user=user, organization=org, role=role)
        return user, org, membership

    return _member
