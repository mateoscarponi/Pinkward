import pytest
from django.core.exceptions import ValidationError

from scopes.validators import normalize_domain, normalize_network


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("203.0.113.7/24", "203.0.113.0/24"),
        (" 1.1.1.0/24 ", "1.1.1.0/24"),
        ("1.1.1.1", "1.1.1.1/32"),
        ("2001:db8:abcd::/48", "2001:db8:abcd::/48"),
    ],
)
def test_networks_are_normalised(raw, expected):
    assert normalize_network(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["8.0.0.0/8", "1.0.0.0/15", "10.0.0.0/24", "192.168.0.0/24", "2001:db8::/16", "not-a-network"],
)
def test_invalid_or_too_large_networks_are_rejected(raw):
    with pytest.raises(ValidationError):
        normalize_network(raw)


def test_documentation_ranges_can_be_disabled(settings):
    settings.ALLOW_DOCUMENTATION_RANGES = False
    with pytest.raises(ValidationError):
        normalize_network("203.0.113.0/24")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Plant.Example.ORG.", "plant.example.org"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_domains_are_normalised(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["*.example.org", "localhost", "1.2.3.4", "-bad.example.org", "example.123", "a" * 64 + ".org"],
)
def test_invalid_domains_are_rejected(raw):
    with pytest.raises(ValidationError):
        normalize_domain(raw)
