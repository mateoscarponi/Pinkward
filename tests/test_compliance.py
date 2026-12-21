"""The mappings to frameworks beyond NIST CSF and CIS and their report (ADR 0016)."""

from __future__ import annotations

import copy
import csv
import io
import json
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from django.urls import reverse
from django.utils import timezone

from drills.models import Drill
from inventory.models import Asset
from knowledge import checks as knowledge_checks
from knowledge import controls
from knowledge.registry import definition
from knowledge.schema import SchemaError
from posture.models import CheckResult
from remediation.models import Finding
from reports import compliance, frameworks, services
from scopes.models import Scope
from tests.test_inventory_import import verified_scope
from tests.test_validation import sign

ORDER = ["hipaa", "pci-dss", "soc2", "iso-27001", "nis2", "cisa-cpg", "cyber-essentials"]


def _file(name: str) -> dict:
    with (controls.COMPLIANCE_DIR / name).open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


# --- The data ----------------------------------------------------------------------------------


def test_the_frameworks_load_and_account_for_every_kind_of_evidence():
    loaded = controls.load()
    assert [f.id for f in loaded] == ORDER
    kinds = controls.evidence_kinds()
    assert "check:security_txt" in kinds
    assert "change:cloud-storage-public" in kinds
    assert "change:check-regressed" not in kinds  # a regressed check counts as that check
    for framework in loaded:
        used = {key for control in framework.controls for key in control.evidence}
        unmapped = {key for key, _ in framework.unmapped}
        assert used | unmapped == set(kinds), framework.id
        assert not used & unmapped
        assert framework.source.startswith("https://")
        for control in framework.controls:
            assert controls.IDENTIFIERS[framework.id].match(control.id)
            low, high = controls.TITLE_LENGTH
            assert low <= len(control.title) <= high
    assert controls.frameworks() == loaded


def test_every_kind_of_evidence_is_described_in_plain_words():
    kinds = controls.evidence_kinds()
    assert kinds["change:lookalike-domain"] == "a change found by monitoring: look-alike domain"
    assert kinds["change:cloud-firewall-open"].endswith(
        ": a cloud firewall opens a sensitive port to everyone"
    )
    assert kinds["change:dmarc-sender-failing"].endswith("your own mail fails DMARC")
    assert controls._lower_first("DMARC fails") == "DMARC fails"  # an acronym keeps its case
    for key, text in kinds.items():
        if key.startswith("change:"):
            assert key.removeprefix("change:") not in text, key  # never the type's raw id


def test_titles_are_our_own_words_not_the_frameworks_short_titles():
    # A few of the official short titles: none of ours may simply repeat one.
    official = {
        "threat intelligence",
        "networks security",
        "use of cryptography",
        "configuration management",
        "monitoring activities",
        "change management",
        "management of technical vulnerabilities",
        "secure authentication",
        "segregation of networks",
        "transmission security",
        "audit controls",
        "risk analysis",
        "risk management",
        "incident handling",
        "supply chain security",
        "manage organizational assets",
        "mitigate known vulnerabilities",
        "implement the principles of least privilege",
        "utilize strong encryption",
        "enable email security",
        "establish change management processes",
        "secure internet-facing devices",
        "identify adverse events",
        "firewalls",
        "secure configuration",
        "security update management",
        "user access control",
    }
    for framework in controls.frameworks():
        for control in framework.controls:
            assert control.title.lower() not in official, (framework.id, control.id)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d.update(extra=1), "unknown keys"),
        (lambda d: d.update(version=2), "version must be"),
        (lambda d: d.update(framework="x"), "framework needs exactly"),
        (lambda d: d["framework"].update(id="nist"), "framework id must be one of"),
        (lambda d: d["framework"].update(source="http://example.com/"), "https://"),
        (lambda d: d["framework"].update(checked="soon"), "checked must be a date"),
        (lambda d: d["framework"].update(about="x" * 401), "about must have"),
        (lambda d: d.update(controls=[]), "controls must be a non-empty list"),
        (lambda d: d["controls"].append("A.5.7"), "invalid control"),
        (lambda d: d["controls"][0].update(id="A.9.1"), "is not a iso-27001 identifier"),
        (lambda d: d["controls"][0].update(id="A.5.38"), "is not a iso-27001 identifier"),
        (lambda d: d["controls"].append(copy.deepcopy(d["controls"][0])), "listed twice"),
        (lambda d: d["controls"][0].update(title="Short"), "title must have"),
        (lambda d: d["controls"][0].update(title=7), "title must be text"),
        (lambda d: d["controls"][0].update(evidence=[]), "evidence must be a non-empty list"),
        (lambda d: d["controls"][0].update(evidence=["telepathy"]), "unknown evidence"),
        (
            lambda d: d["controls"][1].update(evidence=["inventory", "inventory"]),
            "lists a kind twice",
        ),
        (lambda d: d["controls"][0].update(note="x" * 201), "note must have"),
        (lambda d: d.update(unmapped=["check:bimi"]), "unmapped must map"),
        (lambda d: d["unmapped"].update({"telepathy": "No."}), "unknown evidence"),
        (lambda d: d["unmapped"].update({"inventory": "No."}), "both used and unmapped"),
        (lambda d: d.update(unmapped={}), "every kind of evidence"),
    ],
)
def test_a_framework_file_is_refused_when_it_breaks_a_rule(change, message):
    data = _file("iso-27001.yaml")
    change(data)
    with pytest.raises(SchemaError, match=message):
        controls.parse(data, name="iso-27001.yaml")


def test_each_framework_checks_the_shape_of_its_own_identifiers():
    for name, bad in [
        ("hipaa-security-rule.yaml", "164.999(a)"),
        ("pci-dss.yaml", "13.1.1"),
        ("soc2.yaml", "CC10.1"),
        ("soc2.yaml", "A1.2"),  # only the common criteria are mapped
        ("nis2.yaml", "21(2)(k)"),
        ("cisa-cpg.yaml", "3.T"),
        ("cyber-essentials.yaml", "E.6"),
    ]:
        data = _file(name)
        data["controls"][0]["id"] = bad
        with pytest.raises(SchemaError, match="identifier"):
            controls.parse(data, name=name)
    assert controls.parse(_file("hipaa-security-rule.yaml")).checked == "2026-12-06"
    dated = _file("soc2.yaml")
    dated["framework"]["checked"] = timezone.localdate()  # YAML may give a date
    assert controls.parse(dated).checked == timezone.localdate().isoformat()


def test_one_file_per_framework_and_none_missing(tmp_path: Path):
    for name in ("hipaa-security-rule.yaml", "pci-dss.yaml", "soc2.yaml"):
        (tmp_path / name).write_text(
            (controls.COMPLIANCE_DIR / name).read_text(encoding="utf-8"), encoding="utf-8"
        )
    with pytest.raises(SchemaError, match="no file for"):
        controls.load(tmp_path)
    (tmp_path / "copy.yaml").write_text(
        (controls.COMPLIANCE_DIR / "soc2.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    with pytest.raises(SchemaError, match="two files"):
        controls.load(tmp_path)
    with pytest.raises(SchemaError, match="must be a mapping"):
        controls.parse(["not", "a", "mapping"])


def test_the_system_check_names_a_broken_framework(monkeypatch):
    assert knowledge_checks.knowledge_base_is_valid() == []

    def broken():
        raise SchemaError("pci-dss.yaml: unknown evidence 'telepathy'")

    monkeypatch.setattr(knowledge_checks, "load_controls", broken)
    errors = knowledge_checks.knowledge_base_is_valid()
    assert [e.id for e in errors] == ["knowledge.E007"]
    assert "telepathy" in errors[0].msg


# --- Kinds of evidence -------------------------------------------------------------------------


class _Finding:
    def __init__(self, cves=()):
        self.cves = list(cves)


def test_each_finding_and_check_is_the_evidence_it_should_be():
    assert compliance.finding_keys(_Finding(), None) == ["service"]
    assert compliance.finding_keys(_Finding(), definition("rdp-remote-desktop")) == [
        "service",
        "access-service",
    ]
    assert compliance.finding_keys(_Finding([{"id": "CVE-2024-1"}]), definition("redis")) == [
        "service",
        "data-store",
        "known-vulnerability",
    ]
    assert compliance.finding_keys(_Finding(), definition("change:new-host")) == ["change:new-host"]
    regressed = definition("change:check-regressed:dmarc")
    assert compliance.finding_keys(_Finding(), regressed) == ["check:dmarc"]
    assert compliance.check_keys("tls") == ["check:tls"]
    assert compliance.file_name("164.312(a)(1)") == "164.312-a-1"
    assert compliance.file_name("164.308(a)(1)(ii)(A)") == "164.308-a-1-ii-A"
    assert compliance.file_name("A.8.8") == "A.8.8"
    assert compliance.file_name("CC6.1") == "CC6.1"


def test_an_item_lists_the_controls_it_counts_for():
    shown = {f["id"]: f for f in compliance.mapping(["access-service"])}
    assert [c["id"] for c in shown["pci-dss"]["controls"]] == ["8.4.3"]
    assert [c["id"] for c in shown["hipaa"]["controls"]] == ["164.312(a)(1)", "164.312(d)"]
    assert {c["id"] for c in shown["soc2"]["controls"]} == {"CC6.1", "CC6.6"}
    assert compliance.mapping(["check:bimi"]) == []
    assert compliance.codes(["check:tls"]) == {
        "hipaa": "164.312(e)(1)",
        "pci_dss": "4.2.1",
        "soc2": "CC6.7",
        "iso_27001": "A.8.24",
        "nis2": "21(2)(h)",
        "cisa_cpg": "3.K",
        "cyber_essentials": "",
    }
    check = frameworks.for_check("security_txt")
    assert [f["id"] for f in check["compliance"]] == [
        "soc2",
        "iso-27001",
        "nis2",
        "cisa-cpg",
    ]
    found = compliance.empty()
    compliance.add(found, [], {"type": "finding"}, side="met")
    assert found == compliance.empty()  # an item with no kind of evidence counts for nothing


# --- The report --------------------------------------------------------------------------------


@pytest.fixture
def org(member):
    admin, organization, _ = member()
    scope = verified_scope(organization, "192.0.2.0/24")
    domain = verified_scope(organization, "example.com", kind=Scope.Kind.DOMAIN)
    now = timezone.now()

    def asset(ip, port, fingerprint):
        return Asset.objects.create(
            organization=organization,
            scope=scope,
            ip=ip,
            port=port,
            fingerprint_id=fingerprint,
            first_seen=now,
            last_seen=now,
        )

    vpn = asset("192.0.2.10", 443, "ssl-vpn-gateway")
    redis = asset("192.0.2.11", 6379, "redis")
    Finding.objects.create(
        organization=organization,
        asset=vpn,
        fingerprint_id="ssl-vpn-gateway",
        title="VPN gateway",
        priority="immediate",
        priority_rank=4,
        first_seen=now,
        last_seen=now,
        cves=[{"id": "CVE-2024-21762"}],
    )
    Finding.objects.create(
        organization=organization,
        asset=redis,
        fingerprint_id="redis",
        title="Redis",
        priority="urgent",
        priority_rank=3,
        status=Finding.Status.RESOLVED,
        first_seen=now - timedelta(days=10),
        last_seen=now,
        resolved_at=now,
        verified_fixed_at=now,
    )
    site = Asset.objects.create(
        organization=organization,
        scope=domain,
        kind=Asset.Kind.DOMAIN,
        identifier="example.com",
        first_seen=now,
        last_seen=now,
    )
    for check_id, status in (("spf", "fail"), ("tls", "pass")):
        CheckResult.objects.create(
            organization=organization,
            asset=site,
            check_id=check_id,
            status=status,
            summary=check_id,
            checked_at=now,
        )
    Drill.objects.create(
        organization=organization,
        asset=redis,
        fingerprint_id="redis",
        rule_ref="s",
        techniques=["T1190"],
        mode="event",
        status="detected",
        detected_at=now,
    )
    sign(scope, admin)
    return admin, organization


def _rows(report, framework_id):
    framework = next(f for f in report["compliance"] if f["id"] == framework_id)
    return framework, {row["id"]: row for row in framework["rows"]}


@pytest.mark.django_db
def test_each_framework_shows_open_problems_first_by_priority(org):
    _, organization = org
    report = services.executive_report(organization)
    assert [f["id"] for f in report["compliance"]] == ORDER

    pci, rows = _rows(report, "pci-dss")
    assert rows["8.4.3"]["state"] == "gap"  # the VPN, open and Immediate
    assert rows["8.4.3"]["most_urgent"] == "immediate"
    assert rows["5.4.1"]["state"] == "gap"  # the failed SPF check, which has no priority
    assert rows["5.4.1"]["most_urgent"] == ""
    assert (rows["6.3.3"]["gaps"], rows["6.3.3"]["met"]) == (1, 1)  # CVE open, Redis fix verified
    assert rows["4.2.1"]["state"] == "supported"  # TLS passed
    assert rows["11.5.1"]["state"] == "supported"  # the drill was detected
    assert rows["6.5.1"]["state"] == "quiet"
    assert rows["1.4.4"]["met"] == 1  # the Redis finding, fixed
    states = [row["state"] for row in pci["rows"]]
    assert states == sorted(states, key=compliance.ORDER.get)
    gaps = [row for row in pci["rows"] if row["state"] == "gap"]
    assert gaps[-1]["id"] == "5.4.1"  # a check-only gap after every finding gap
    assert pci["accepted"] == 0
    assert pci["gaps"] + pci["supported"] + pci["quiet"] == len(pci["rows"])

    _, hipaa = _rows(report, "hipaa")
    assert hipaa["164.312(e)(1)"]["state"] == "supported"
    assert hipaa["164.308(a)(8)"]["met"] == 2  # signed rules of engagement and the drill
    assert hipaa["164.308(a)(1)(ii)(A)"]["state"] == "supported"  # the inventory
    _, soc2 = _rows(report, "soc2")
    assert soc2["CC2.3"]["state"] == "quiet"
    assert soc2["CC4.2"]["met"] == 1
    _, iso = _rows(report, "iso-27001")
    assert iso["A.8.34"]["state"] == "supported"
    assert iso["A.8.8"]["most_urgent"] == "immediate"
    assert "a fix that a retest confirmed" in iso["A.8.8"]["counts"]


@pytest.mark.django_db
def test_an_accepted_risk_is_never_counted_as_support(client, org):
    admin, organization = org
    redis = Asset.objects.get(organization=organization, port=6379)
    now = timezone.now()
    second = Asset.objects.create(
        organization=organization,
        scope=redis.scope,
        ip="192.0.2.12",
        port=6380,
        fingerprint_id="redis",
        first_seen=now,
        last_seen=now,
    )
    accepted = Finding.objects.create(
        organization=organization,
        asset=second,
        fingerprint_id="redis",
        title="Second Redis",
        priority="planned",
        priority_rank=2,
        status=Finding.Status.ACCEPTED,
        first_seen=now,
        last_seen=now,
    )

    def ids(items):
        return [item.get("id") for item in items if item["type"] == "finding"]

    found = services.evidence(organization)
    row = found["compliance"]["pci-dss"]["1.4.4"]
    assert ids(row["accepted"]) == [accepted.pk]
    assert accepted.pk not in ids(row["met"]) + ids(row["gaps"])
    buckets = list(found["csf"].values()) + list(found["cis"].values())
    assert all(accepted.pk not in ids(b["met"]) + ids(b["gaps"]) for b in buckets)
    assert any(accepted.pk in ids(b["accepted"]) for b in buckets)  # listed apart, not lost

    report = services.executive_report(organization)
    pci, rows = _rows(report, "pci-dss")
    assert rows["1.4.4"]["state"] == "accepted"  # fixed once, accepted once: not supported
    assert (rows["1.4.4"]["accepted"], rows["1.4.4"]["met"]) == (1, 1)
    assert rows["1.4.4"]["state_label"] == "Risk accepted"
    assert pci["accepted"] == 1
    states = [r["state"] for r in pci["rows"]]
    assert states == sorted(states, key=compliance.ORDER.get)
    view = report["frameworks"]
    counted = [r for f in view["functions"] for r in f["rows"]] + view["cis"]
    assert sum(r["accepted"] for r in counted) >= 1  # the NIST CSF and CIS views count it apart

    client.force_login(admin)
    page = client.get(reverse("reports:executive", args=[organization.slug])).content.decode()
    assert 'class="badge badge-neutral">Risk accepted' in page
    assert "1 risk accepted" in page
    assert "1 with an accepted risk" in page
    with pytest.raises(ValueError, match="unknown side"):
        compliance.add(compliance.empty(), ["service"], {}, side="maybe")


@pytest.mark.django_db
def test_the_executive_report_says_it_is_guidance_not_a_certification(client, org):
    admin, organization = org
    client.force_login(admin)
    page = client.get(reverse("reports:executive", args=[organization.slug])).content.decode()
    assert "Guidance, not a certification." in page
    for name in ("HIPAA Security Rule", "PCI DSS", "SOC 2 (Trust Services Criteria)"):
        assert name in page
    assert "ISO/IEC 27001:2022, Annex A" in page
    assert "<code>164.312(d)</code>" in page
    assert "most urgent: Immediate" in page
    assert 'class="badge badge-immediate">Open problems' in page
    assert 'class="badge badge-warn">Open problems' in page  # SPF failed, no priority
    assert 'class="badge badge-neutral">No evidence yet' in page
    assert "What counts for each control" in page
    assert "Only a scan by a PCI-approved scanning vendor (ASV) counts" in page
    assert 'href="https://www.iso.org/standard/27001"' in page


@pytest.mark.django_db
def test_exports_and_the_evidence_pack_carry_each_framework(client, org):
    admin, organization = org
    client.force_login(admin)
    findings = client.get(reverse("reports:findings_csv", args=[organization.slug]))
    rows = list(csv.DictReader(io.StringIO(findings.content.decode())))
    vpn = next(r for r in rows if r["service"] == "ssl-vpn-gateway")
    assert "8.4.3" in vpn["pci_dss"].split(";")
    assert "164.312(d)" in vpn["hipaa"].split(";")
    assert "CC6.6" in vpn["soc2"].split(";")
    assert "A.8.8" in vpn["iso_27001"].split(";")
    checks = client.get(reverse("reports:checks_csv", args=[organization.slug]))
    rows = csv.DictReader(io.StringIO(checks.content.decode()))
    spf = next(r for r in rows if r["check"] == "spf")
    assert spf["pci_dss"] == "5.4.1"

    data = client.get(reverse("reports:json", args=[organization.slug])).json()
    assert [f["id"] for f in data["compliance"]] == ORDER

    pack = client.get(reverse("reports:evidence", args=[organization.slug]))
    with zipfile.ZipFile(io.BytesIO(pack.content)) as archive:
        names = set(archive.namelist())
        control = json.loads(archive.read("evidence/pci-dss/8.4.3.json"))
        hipaa = json.loads(archive.read("evidence/hipaa/164.308-a-1-ii-B.json"))
        manifest = json.loads(archive.read("manifest.json"))
        readme = archive.read("README.txt").decode()
        report = archive.read("report.html").decode()
    assert "evidence/iso-27001/A.8.34.json" in names
    assert "evidence/soc2/CC6.6.json" in names
    assert control["framework"] == "PCI DSS"
    assert control["guidance"].startswith("Guidance, not a certification")
    assert [item["title"] for item in control["gaps"]] == ["VPN gateway"]
    assert {item["type"] for item in hipaa["met"]} == {"finding", "verified_fix"}
    assert "evidence/pci-dss/8.4.3.json" in {f["path"] for f in manifest["files"]}
    assert "evidence/hipaa/, evidence/pci-dss/" in readme
    assert "Guidance, not a certification." in report


@pytest.mark.django_db
def test_the_finding_page_lists_the_controls_it_counts_for(client, org):
    admin, organization = org
    client.force_login(admin)
    finding = Finding.objects.get(fingerprint_id="ssl-vpn-gateway")
    page = client.get(
        reverse("remediation:detail", args=[organization.slug, finding.pk])
    ).content.decode()
    assert "<b>PCI DSS</b>" in page
    assert "<code>8.4.3</code> Remote access from outside the network" in page
    assert "<b>ISO/IEC 27001:2022, Annex A</b>" in page
    assert "Guidance, not a certification." in page
