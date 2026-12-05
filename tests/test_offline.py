"""The test suite never reaches past this computer (tests/conftest.py)."""

import socket

import pytest


def test_the_suite_never_reaches_the_network(no_internet):
    attempts = no_internet
    with pytest.raises(OSError, match="tests may not reach"):
        socket.getaddrinfo("www.example.com", 443)
    with pytest.raises(OSError, match="tests may not reach"):
        socket.create_connection(("192.0.2.1", 80), timeout=0.1)
    with pytest.raises(OSError, match="tests may not reach"):
        socket.gethostbyaddr("198.51.100.7")
    assert attempts == [
        "name lookup 'www.example.com'",
        "connect ('192.0.2.1', 80)",
        "reverse lookup '198.51.100.7'",
    ]
    attempts.clear()  # the refusals above were the point of this test
    # This computer stays reachable, for local listeners.
    assert socket.getaddrinfo("127.0.0.1", 80)
