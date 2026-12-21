"""Map findings, posture checks and drills to NIST CSF 2.0 and CIS Controls v8.

CSF 2.0 identifiers and wording come from NIST CSWP 29 (February 26, 2024). The mapping
is deliberately coarse: it says which outcome a piece of evidence supports, not that the outcome
is fully achieved.
"""

from __future__ import annotations

CSF_FUNCTIONS = {
    "GV": "Govern",
    "ID": "Identify",
    "PR": "Protect",
    "DE": "Detect",
    "RS": "Respond",
    "RC": "Recover",
}

CSF_SUBCATEGORIES = {
    "GV.RR-02": "Roles, responsibilities, and authorities related to cybersecurity risk "
    "management are established, communicated, understood, and enforced",
    "GV.SC-04": "Suppliers are known and prioritized by criticality",
    "GV.SC-05": "Requirements to address cybersecurity risks in supply chains are established, "
    "prioritized, and integrated into contracts and other types of agreements with suppliers and "
    "other relevant third parties",
    "GV.SC-07": "The risks posed by a supplier, their products and services, and other third "
    "parties are understood, recorded, prioritized, assessed, responded to, and monitored over the "
    "course of the relationship",
    "ID.AM-01": "Inventories of hardware managed by the organization are maintained",
    "ID.AM-02": "Inventories of software, services, and systems managed by the organization are "
    "maintained",
    "ID.AM-08": "Systems, hardware, software, services, and data are managed throughout their life "
    "cycles",
    "ID.RA-01": "Vulnerabilities in assets are identified, validated, and recorded",
    "ID.RA-03": "Internal and external threats to the organization are identified and recorded",
    "ID.RA-08": "Processes for receiving, analyzing, and responding to vulnerability disclosures "
    "are established",
    "PR.AA-05": "Access permissions, entitlements, and authorizations are defined in a policy, "
    "managed, enforced, and reviewed",
    "PR.DS-02": "The confidentiality, integrity, and availability of data-in-transit are protected",
    "PR.PS-01": "Configuration management practices are established and applied",
    "PR.PS-02": "Software is maintained, replaced, and removed commensurate with risk",
    "PR.IR-01": "Networks and environments are protected from unauthorized logical access and "
    "usage",
    "DE.CM-01": "Networks and network services are monitored to find potentially adverse events",
    "RS.MI-02": "Incidents are eradicated",
}

# The numbers are those of CIS Controls v8; the words are ours. The controls' own text is under a
# licence (CC BY-NC-ND) that an Apache-2.0 project cannot pass on.
CIS_CONTROLS = {
    1: "Know every device you have",
    2: "Know every program you run",
    3: "Protect your data",
    4: "Set systems up safely",
    6: "Control who can get in",
    7: "Keep finding and fixing weaknesses",
    8: "Keep and read activity logs",
    9: "Protect email and browsing",
    12: "Look after the network's equipment",
    13: "Watch the network and defend it",
    15: "Manage your providers",
    16: "Keep applications safe",
    17: "Be ready to respond to an incident",
    18: "Test your defences",
}

POSTURE_MAP = {
    "spf": (["PR.PS-01"], [9]),
    "dmarc": (["PR.PS-01"], [9]),
    "spf_lookups": (["PR.PS-01"], [9]),
    "dmarc_reports": (["PR.PS-01"], [9]),
    "dkim": (["PR.PS-01"], [9]),
    "tls_reports": (["PR.PS-01"], [9]),
    "caa": (["PR.PS-01"], [3]),
    "domain_expiry": (["ID.AM-02"], [1]),
    "domain_lock": (["PR.PS-01"], [12]),
    "name_servers": (["PR.PS-01"], [12]),
    "bimi": (["PR.PS-01"], [9]),
    "mta_sts": (["PR.DS-02"], [3, 9]),
    "dnssec": (["PR.PS-01"], [12]),
    "tls": (["PR.DS-02"], [3]),
    "headers": (["PR.PS-01"], [16]),
    "security_txt": (["ID.RA-08"], [17]),
    "dangling_cname": (["ID.AM-02"], [1]),
}

# Knowledge packs whose exposure is mostly about who can reach a service.
ACCESS_PACKS = {"remote-access", "web", "cloud", "business-servers", "ci-cd", "ai-services"}


def finding_mapping(finding, fingerprint=None) -> tuple[list[str], list[int]]:
    """CSF subcategories and CIS controls a finding is evidence against.

    A finding opened by surface monitoring (ADR 0007) maps like what changed: its posture check,
    or the outcomes its change type names.
    """
    if getattr(fingerprint, "is_change", False):
        if fingerprint.check:
            csf, cis = POSTURE_MAP.get(fingerprint.check, ([], []))
            return list(csf), sorted(cis)
        return list(fingerprint.csf), sorted(fingerprint.cis)
    csf = ["ID.RA-01", "PR.IR-01"]
    cis = [4, 12]
    if finding.cves:
        csf.append("PR.PS-02")
        cis.append(7)
    if fingerprint is not None and fingerprint.pack in ACCESS_PACKS:
        csf.append("PR.AA-05")
        cis.append(6)
    return csf, sorted(set(cis))


def function_of(subcategory: str) -> str:
    return CSF_FUNCTIONS[subcategory.split(".")[0]]


def describe(codes, controls) -> dict:
    """CSF subcategories and CIS controls with their names, for showing one item's mapping."""
    return {
        "csf": [
            {"code": code, "function": function_of(code), "text": CSF_SUBCATEGORIES.get(code, "")}
            for code in codes
        ],
        "cis": [{"number": n, "title": CIS_CONTROLS.get(n, "")} for n in controls],
    }


def for_finding(finding) -> dict:
    """The finding's CSF subcategories and CIS controls, and the controls of the other
    frameworks it counts for (ADR 0016)."""
    from knowledge.registry import definition

    from . import compliance

    fingerprint = definition(finding.fingerprint_id)
    shown = describe(*finding_mapping(finding, fingerprint))
    shown["compliance"] = compliance.mapping(compliance.finding_keys(finding, fingerprint))
    return shown


def for_check(check_id: str) -> dict:
    from . import compliance

    shown = describe(*POSTURE_MAP.get(check_id, ([], [])))
    shown["compliance"] = compliance.mapping(compliance.check_keys(check_id))
    return shown
