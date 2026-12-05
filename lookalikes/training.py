"""Recorded answers for the look-alike domains of the Saltmarsh Logistics training scenario.

The scenario's verified domain is example.com. Its look-alikes live under .test, a name reserved
for testing (RFC 2606), and example.net, reserved for documentation; their addresses come from
203.0.113.0/24 (RFC 5737). The answers imitate the crt.sh JSON interface, public DNS and RDAP,
and nothing is sent anywhere.

* examp1e.test: "1" in place of "l", a certificate three days old, a web address and mail
  servers: ready for phishing.
* example-login.test: the name with "login", a six-day-old certificate and a web address.
* xn--exmple-4nf.test ("example" with a Cyrillic letter in place of the "a"): a web address and a
  45-day-old certificate.
* exampel.test: two letters swapped, name servers only: watched, no finding.
* example.net: another ending, reserved for documentation; marked harmless when the scenario
  loads (``HARMLESS``).

Certificate dates are counted back from the moment of the check, so the scenario looks the same
whenever it is loaded; each certificate keeps its log id, so a check never mistakes the same
certificate for a new one.
"""

from __future__ import annotations

import re
from datetime import timedelta

from django.utils import timezone

from notices.contacts import Contact

DOMAIN = "example.com"
ISSUER = "C=XX, O=Example Trust Services, CN=Example TLS CA 2026"
HARMLESS = {
    "example.net": "Reserved for documentation (RFC 2606): nobody can register it to imitate us."
}

# (log id, names in the certificate, days since it was issued, days it is valid)
CERTIFICATES = (
    (9100001, ("examp1e.test", "www.examp1e.test", "login.examp1e.test"), 3, 90),
    (9100002, ("example-login.test",), 6, 90),
    (9100003, ("xn--exmple-4nf.test", "www.xn--exmple-4nf.test"), 45, 90),
    (9100004, ("exampel.test",), 200, 397),
    (9100005, ("example.net", "www.example.net"), 120, 397),
    # The scenario's own certificates, and a name that only contains "example": the name search
    # finds them too, and the check leaves them out.
    (9100010, ("example.com", "www.example.com"), 30, 90),
    (9100011, ("vpn.example.com",), 78, 90),
    (9100012, ("counterexample.test",), 15, 90),
)

DNS = {
    "examp1e.test": {
        "NS": ["ns1.examp1e.test"],
        "A": ["203.0.113.66"],
        "MX": ["mail.examp1e.test"],
        "TXT": ["v=spf1 a mx -all"],
    },
    "example-login.test": {"NS": ["ns1.hosting.example.org"], "A": ["203.0.113.67"]},
    "xn--exmple-4nf.test": {"NS": ["ns1.hosting.example.org"], "A": ["203.0.113.68"]},
    "exampel.test": {"NS": ["ns1.parking.example.org", "ns2.parking.example.org"]},
    "example.net": {
        "NS": ["ns1.example.org"],
        "A": ["203.0.113.70"],
        "MX": [""],  # null MX (RFC 7505): it accepts no mail
        "TXT": ["v=spf1 -all"],  # and sends none
    },
}

REGISTRAR_RDAP = "https://rdap.registry.example.org/"
HOSTING_RDAP = "https://rdap.registry.example.net/"


def _matcher(question: str) -> re.Pattern:
    """crt.sh treats ``%`` as "anything", like SQL LIKE."""
    return re.compile(".*".join(re.escape(part) for part in question.lower().split("%")))


def certificates(question: str, *, now=None) -> list[dict]:
    """The recorded certificate-log answer to one question, in the crt.sh JSON shape."""
    now = now or timezone.now()
    pattern = _matcher(question)
    answer = []
    for log_id, names, age, valid in CERTIFICATES:
        matching = [name for name in names if pattern.fullmatch(name)]
        if not matching:
            continue
        issued = (now - timedelta(days=age)).replace(microsecond=0)
        answer.append(
            {
                "issuer_ca_id": 9100,
                "issuer_name": ISSUER,
                "common_name": names[0],
                "name_value": "\n".join(matching),
                "id": log_id,
                "entry_timestamp": issued.strftime("%Y-%m-%dT%H:%M:%S.000"),
                "not_before": issued.strftime("%Y-%m-%dT%H:%M:%S"),
                "not_after": (issued + timedelta(days=valid)).strftime("%Y-%m-%dT%H:%M:%S"),
                "serial_number": f"{log_id:032x}",
            }
        )
    return answer


def lookup(name: str, rdtype: str) -> list[str]:
    return list(DNS.get(name, {}).get(rdtype, []))


def sources(*, now=None) -> dict:
    """What a check of a training organization reads instead of the internet. Recorded answers
    cost nothing, so every variant is asked about, without pauses."""
    return {
        "ct": lambda question: certificates(question, now=now),
        "lookup": lookup,
        "limit": 1000,
        "pace": 0.0,
    }


def takedown_contacts(name: str, addresses) -> list[Contact]:
    """Recorded RDAP answers: the registrar's abuse desk, then the hosting provider's."""
    found = [
        Contact(
            "abuse@registrar.example.org",
            "rdap_abuse",
            f"{REGISTRAR_RDAP}domain/{name} (registrar)",
            "The registrar can suspend the domain.",
        )
    ]
    if addresses:
        found.append(
            Contact(
                "abuse@hosting.example.net",
                "rdap_abuse",
                f"{HOSTING_RDAP}ip/{addresses[0]} (hosting provider)",
                "The hosting provider can take the site down.",
            )
        )
    return found


def record_training_check(organization, user) -> bool:
    """The scenario's first look-alike check, once: recorded answers through the real pipeline,
    then example.net marked harmless as a person would. Returns False if it already ran."""
    from . import services
    from .models import Lookalike, LookalikeCheck

    if LookalikeCheck.objects.filter(organization=organization).exists():
        return False
    if not organization.scopes.active().filter(value=DOMAIN).exists():
        return False
    services.run_check(organization, trigger=LookalikeCheck.Trigger.TRAINING, sources=sources())
    for name, note in HARMLESS.items():
        lookalike = Lookalike.objects.filter(organization=organization, name=name).first()
        if lookalike is not None and not lookalike.is_decided:
            services.decide(lookalike, status=Lookalike.Status.HARMLESS, user=user, note=note)
    return True
