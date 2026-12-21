"""Build the photo of an organization's surface after a discovery or a posture run.

A photo starts from the previous one and replaces the part the run observed: one verified
domain's discovery, or the posture checks. Each photo is therefore complete on its own.

Public data sources fail now and then: certificate logs time out and DNS answers go missing. So
that one bad answer never reports half the surface as gone, a photo keeps what it could not
observe this time:

* names found only in certificate logs stay when the logs did not answer;
* a name is dropped only after two discoveries in a row miss it (``REMOVE_AFTER_MISSES``);
* a name that was not resolved this time keeps the addresses it had;
* an empty MX or NS answer keeps the previous servers until a second run confirms it;
* a company that issued a certificate for a name stays known after the certificate ended;
* a posture check that could not run keeps its previous verdict as its *settled* status.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable
from datetime import datetime

VERSION = 1
REMOVE_AFTER_MISSES = 2
FAILING = ("warn", "fail")


def empty() -> dict:
    return {"version": VERSION, "taken_at": "", "domains": {}, "posture": None}


def _names(values: Iterable[str]) -> list[str]:
    return sorted({str(value).lower().rstrip(".") for value in values if value})


def _active_domain_ids(scopes) -> set[int]:
    return {scope.pk for scope in scopes if scope.kind == "domain"}


def _prune(data: dict, scopes) -> None:
    """Forget domains whose scope is no longer verified: their data stop being shown."""
    active = _active_domain_ids(scopes)
    data["domains"] = {
        seed: section for seed, section in data["domains"].items() if section["scope"] in active
    }


def with_discovery(
    previous: dict | None, *, seed: str, scope_id: int, run_id: int, found, scopes, taken_at
) -> dict:
    """The previous photo with the domain ``seed`` replaced by what discovery just found."""
    from inventory.discovery import _in_scope

    data = copy.deepcopy(previous) if previous else empty()
    scopes = list(scopes)
    _prune(data, scopes)
    old = data["domains"].get(seed) or {}
    old_names = old.get("names", {})

    names: dict[str, dict] = {}
    for name, sources in found.hostnames.items():
        entry = {
            "sources": sorted(sources),
            "in_scope": _in_scope(scopes, hostname=name) is not None,
            "missed": 0,
        }
        records = found.records.get(name)
        before = old_names.get(name, {})
        if records is not None:
            entry.update(
                resolved=True,
                a=_names(records.get("A", [])),
                aaaa=_names(records.get("AAAA", [])),
                cname=_names(records.get("CNAME", [])),
            )
        elif before.get("resolved"):
            # Not resolved this time (the run hit its limit): keep what was known.
            entry.update(resolved=True, a=before["a"], aaaa=before["aaaa"], cname=before["cname"])
        else:
            entry.update(resolved=False, a=[], aaaa=[], cname=[])
        names[name] = entry

    for name, before in old_names.items():
        if name in names:
            continue
        carried = {**before, "in_scope": _in_scope(scopes, hostname=name) is not None}
        if set(before.get("sources", [])) <= {"ct"} and not found.ct_ok:
            names[name] = carried  # certificate logs did not answer: not observed this time
            continue
        missed = before.get("missed", 0) + 1
        if missed < REMOVE_AFTER_MISSES:
            names[name] = {**carried, "missed": missed}

    addresses = {
        ip: {
            "in_scope": _in_scope(scopes, ip=ip) is not None,
            "network": (found.networks.get(ip) or {}).get("network", ""),
        }
        for ip in found.addresses
    }
    for ip, before in old.get("addresses", {}).items():
        still_named = any(
            ip in entry.get("a", []) + entry.get("aaaa", []) for entry in names.values()
        )
        if ip not in addresses and still_named:
            addresses[ip] = {**before, "in_scope": _in_scope(scopes, ip=ip) is not None}

    # Every company that ever issued a certificate for each name: a photo never forgets one.
    issuers = {name: set(known) for name, known in old.get("issuers", {}).items()}
    for certificate in found.certificates:
        for name in certificate["names"]:
            if name in names:
                issuers.setdefault(name, set()).add(certificate["issuer"])

    zone = found.records.get(seed, {})
    section = {
        "scope": scope_id,
        "run": run_id,
        "observed_at": taken_at.isoformat(),
        "ct_ok": bool(found.ct_ok),
        "names": dict(sorted(names.items())),
        "addresses": dict(sorted(addresses.items())),
        "issuers": {name: sorted(known) for name, known in sorted(issuers.items())},
    }
    for rdtype in ("mx", "ns"):
        current = _names(zone.get(rdtype.upper(), []))
        missed = 0
        if not current and old.get(rdtype):
            missed = old.get(f"{rdtype}_missed", 0) + 1
            if missed < REMOVE_AFTER_MISSES:
                current = old[rdtype]
            else:
                missed = 0
        section[rdtype] = current
        section[f"{rdtype}_missed"] = missed
    data["domains"][seed] = section
    data["domains"] = dict(sorted(data["domains"].items()))
    data["taken_at"] = taken_at.isoformat()
    return data


def expiry_only(evidence: dict) -> bool:
    """True when a TLS result's only problem can be its certificate's expiry date.

    The TLS check names every other problem in its evidence (deprecated versions, weak suites,
    no forward secrecy). An untrusted certificate leaves no expiry date in the evidence.
    """
    return (
        bool(evidence.get("not_after"))
        and not evidence.get("legacy_versions")
        and not evidence.get("weak_ciphers")
        and evidence.get("forward_secrecy", True) is not False
    )


def with_posture(previous: dict | None, *, results, scopes, taken_at: datetime) -> dict:
    """The previous photo with the posture part replaced by the latest check results."""
    data = copy.deepcopy(previous) if previous else empty()
    scopes = list(scopes)
    _prune(data, scopes)
    old = data.get("posture") or {}
    old_hosts = old.get("hosts", {})
    old_certificates = old.get("certificates", {})
    hosts: dict[str, dict] = {}
    certificates: dict[str, str] = {}
    for result in results:
        identifier = result.asset.identifier
        host = hosts.setdefault(identifier, {"scope": result.asset.scope_id, "checks": {}})
        before = old_hosts.get(identifier, {}).get("checks", {}).get(result.check_id) or {}
        if result.status == "error":
            # Could not check: keep the previous verdict, with its explanation and fix.
            entry = {
                **{k: v for k, v in before.items() if k != "error"},
                "status": "error",
                "settled": before.get("settled"),
                "error": result.summary[:300],
            }
            if not before:
                entry.update(summary=result.summary[:300], fix=result.fix[:600])
        else:
            entry = {"status": result.status, "settled": result.status}
            if result.status in FAILING:
                entry["summary"] = result.summary[:300]
                entry["fix"] = result.fix[:600]
            if result.check_id == "tls":
                entry["expiry_only"] = expiry_only(result.evidence or {})
        if result.check_id == "tls":
            not_after = (result.evidence or {}).get("not_after", "")
            if not_after:
                certificates[identifier] = not_after
            elif identifier in old_certificates:
                certificates[identifier] = old_certificates[identifier]
        host["checks"][result.check_id] = entry
    data["posture"] = {
        "checked_at": taken_at.isoformat(),
        "hosts": dict(sorted(hosts.items())),
        "certificates": dict(sorted(certificates.items())),
    }
    data["taken_at"] = taken_at.isoformat()
    return data


def count_hostnames(data: dict) -> int:
    return len({name for section in data["domains"].values() for name in section["names"]})


def count_checks(data: dict) -> int:
    return sum(
        len(host["checks"]) for host in ((data.get("posture") or {}).get("hosts") or {}).values()
    )
