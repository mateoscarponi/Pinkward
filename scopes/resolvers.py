"""Read a challenge from several places at once (B2 of the review; research R20.1 to R20.3).

One resolver is one point of failure: whoever poisons its cache, or runs it, could "prove" a domain
that is not theirs. So every configured resolver is asked separately, and the proof counts only
when at least two answer, every one that answers sees the record, and the name is not an alias to
somebody else's zone. Validating resolvers refuse a forged answer in a signed zone, and the reply
says whether the zone is signed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import dns.exception
import dns.flags
import dns.resolver
from django.conf import settings

QUORUM = 2


@dataclass
class Observed:
    """What the resolvers saw at one name. ``records`` holds only what all of them agree on."""

    records: list[str] = field(default_factory=list)
    answered: int = 1
    asked: int = 1
    signed: bool = False
    alias: str = ""
    problem: str = ""  # why the answers cannot be used, in plain words

    def as_evidence(self) -> dict:
        return {
            "resolvers": self.asked,
            "answered": self.answered,
            "signed": self.signed,
            **({"alias": self.alias} if self.alias else {}),
        }


def _nameservers() -> list[str]:
    if settings.OWNERSHIP_RESOLVERS:
        return list(settings.OWNERSHIP_RESOLVERS)
    if settings.DNS_RESOLVERS:
        return list(settings.DNS_RESOLVERS)
    return [str(server) for server in dns.resolver.Resolver().nameservers]


def _resolver(server: str) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [server]
    resolver.lifetime = 4.0
    resolver.use_edns(0, dns.flags.DO, 1232)
    resolver.flags = dns.flags.RD | dns.flags.AD
    return resolver


def _ask(server: str, name: str):
    """The answer of one resolver, or None when it did not give a usable one."""
    resolver = _resolver(server)
    try:
        answer = resolver.resolve(f"{name}.", "TXT", raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return set(), False, ""
    except dns.exception.DNSException:
        return None
    records = {
        b"".join(rdata.strings).decode("utf-8", errors="replace").strip()
        for rdata in answer.rrset or []
    }
    final = answer.canonical_name.to_text().rstrip(".").lower()
    alias = final if final != name.rstrip(".").lower() else ""
    return records, bool(answer.response.flags & dns.flags.AD), alias


def _ask_addresses(server: str, name: str):
    """The addresses one resolver gives for a host name, or None when it gave no usable answer."""
    resolver = _resolver(server)
    found, signed, alias, answered = set(), True, "", False
    for rdtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(f"{name}.", rdtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            answered = True
            continue
        except dns.exception.DNSException:
            continue
        answered = True
        found |= {rdata.to_text() for rdata in answer.rrset or []}
        signed = signed and bool(answer.response.flags & dns.flags.AD)
        final = answer.canonical_name.to_text().rstrip(".").lower()
        alias = alias or (final if final != name.rstrip(".").lower() else "")
    return (found, signed, alias) if answered else None


def observe_addresses(name: str) -> Observed:
    """Where every resolver says a host is. ``records`` holds the addresses all of them give:
    a fetch from one of those reaches the same server whichever resolver is asked. Different
    answers are usual here (one name, several servers), so they are no problem by themselves."""
    seen = _observe(name, _ask_addresses)
    if seen.problem and seen.answered >= min(QUORUM, seen.asked) and seen.answered:
        seen.problem = ""
    return seen


def observe_txt(name: str) -> Observed:
    return _observe(name, _ask)


def _observe(name: str, ask) -> Observed:
    servers = list(dict.fromkeys(_nameservers()))
    answers = [answer for server in servers if (answer := ask(server, name)) is not None]
    result = Observed(answered=len(answers), asked=len(servers))
    if len(answers) < min(QUORUM, len(servers)) or not answers:
        result.problem = (
            f"Only {len(answers)} of {len(servers)} DNS resolvers answered; at least "
            f"{min(QUORUM, max(len(servers), 1))} are needed."
        )
        return result
    result.records = sorted(set.intersection(*(records for records, _, _ in answers)))
    result.signed = all(signed for _, signed, _ in answers)
    result.alias = next((alias for _, _, alias in answers if alias), "")
    if set.union(*(records for records, _, _ in answers)) - set(result.records):
        result.problem = "The DNS resolvers do not agree yet: a change takes time to spread."
    return result
