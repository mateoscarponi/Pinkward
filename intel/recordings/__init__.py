"""Recorded search-engine answers, for training organizations and the test suite.

Everything here is synthetic: documentation addresses (RFC 5737), ``example.com`` names. The files
follow the shape of Shodan's host answer (research R3.7). An address without a file answers like
the API does when it has nothing on an address.
"""

import ipaddress
import json
from pathlib import Path

FOLDER = Path(__file__).resolve().parent


# Which recordings each training organization gets (by slug); others get none.
SCENARIOS = {"saltmarsh-logistics-training": "logistics"}


def scenario_for(organization) -> str:
    return SCENARIOS.get(organization.slug, "")


def shodan(path: str, scenario: str = "logistics") -> dict | None:
    """The recorded answer to ``/shodan/host/<ip>`` in a scenario, or None."""
    prefix = "/shodan/host/"
    if not path.startswith(prefix):
        return None
    try:
        address = ipaddress.ip_address(path[len(prefix) :])
    except ValueError:
        return None
    if not scenario:
        return None
    file = FOLDER / "shodan" / scenario / f"{address}.json"
    if not file.is_file():
        return None
    return json.loads(file.read_text(encoding="utf-8"))
