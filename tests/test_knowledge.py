import copy
import re
from pathlib import Path

import pytest
import yaml

from knowledge import checks
from knowledge.registry import FINGERPRINT_DIR, KnowledgeBase, load_directory
from knowledge.schema import Confidence, SchemaError, parse_fingerprint

KB = load_directory()
SAMPLE = yaml.safe_load(
    (FINGERPRINT_DIR / "industrial-and-building" / "modbus-tcp.yaml").read_text(encoding="utf-8")
)


def test_every_fingerprint_is_valid_and_complete():
    assert len(KB) >= 15
    for fp in KB.all():
        assert len(fp.remediation) >= 3
        assert fp.references
        assert fp.techniques
        assert fp.mitigations
        if fp.exploitation != "none":
            assert fp.exploitation_evidence, fp.id


def test_removing_exposure_is_always_the_first_step():
    for fp in KB.all():
        first = fp.remediation[0].title.lower()
        assert any(word in first for word in ("internet", "disable", "stop exposing")), fp.id


def test_suricata_sids_are_unique_and_local():
    sids = [rule.sid for fp in KB.all() for rule in fp.suricata]
    assert len(sids) == len(set(sids))
    assert all(1_000_000 <= sid < 2_000_000 for sid in sids)


def test_research_references_exist_in_research_doc():
    research = (Path(__file__).resolve().parent.parent / "docs" / "research.md").read_text("utf-8")
    cited = {ref for fp in KB.all() for ref in fp.exploitation_evidence}
    for ref in cited:
        assert f"| {ref} |" in research, ref


def test_knowledge_base_contains_no_targeting_content():
    """Fingerprints classify data in scope; they never describe how to find or break in."""
    forbidden = re.compile(
        r"(\bnet:|\bcountry:|\bgeo:|http\.title|\bdork"
        r"|default password is|admin:admin|exploit code)",
        re.IGNORECASE,
    )
    for path in FINGERPRINT_DIR.rglob("*.yaml"):
        assert not forbidden.search(path.read_text(encoding="utf-8")), path.name


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda d: d.update(unexpected=True), "unknown keys"),
        (lambda d: d.pop("remediation"), "missing keys"),
        (lambda d: d.update(remediation=d["remediation"][:2]), "at least 3 steps"),
        (lambda d: d["attack"].update(techniques=["T0812"]), "legacy"),
        (lambda d: d["attack"].update(techniques=["X1234"]), "malformed"),
        (lambda d: d["exploitation"].update(evidence=[]), "must cite evidence"),
        (lambda d: d["references"].append({"title": "x", "url": "http://insecure"}), "https"),
        (lambda d: d["detection"]["suricata"][0].update(sid=99), "sid range"),
        (lambda d: d.update(pack="weapons"), "pack must be one of"),
        (lambda d: d["match"].update(ports=[]), "port numbers"),
    ],
)
def test_schema_rejects_bad_entries(mutation, message):
    data = copy.deepcopy(SAMPLE)
    mutation(data)
    with pytest.raises(SchemaError, match=message):
        parse_fingerprint(data)


def test_duplicate_ids_and_sids_are_rejected():
    fp = parse_fingerprint(copy.deepcopy(SAMPLE))
    with pytest.raises(SchemaError):
        KnowledgeBase([fp, fp])


@pytest.mark.parametrize(
    ("observation", "expected_id", "confidence"),
    [
        ({"port": 502, "transport": "tcp"}, "modbus-tcp", Confidence.MEDIUM),
        (
            {"port": 502, "transport": "tcp", "protocol": "ics;modbus"},
            "modbus-tcp",
            Confidence.HIGH,
        ),
        ({"port": 20256, "transport": "tcp"}, "unitronics-pcom", Confidence.LOW),
        ({"port": 8080, "transport": "tcp", "vendor": "Hikvision"}, "ip-camera", Confidence.HIGH),
        ({"port": 47808, "transport": "udp"}, "bacnet", Confidence.MEDIUM),
    ],
)
def test_classification(observation, expected_id, confidence):
    match = KB.classify(**observation)
    assert match.fingerprint.id == expected_id
    assert match.confidence == confidence


def test_unknown_services_are_not_classified():
    assert KB.classify(port=47808, transport="tcp") is None
    assert KB.classify(port=65000, transport="tcp") is None


def test_system_check_reports_invalid_knowledge_base(monkeypatch):
    assert checks.knowledge_base_is_valid() == []

    def broken():
        raise SchemaError("broken.yaml: bad")

    monkeypatch.setattr(checks, "load_directory", broken)
    errors = checks.knowledge_base_is_valid()
    assert errors
    assert errors[0].id == "knowledge.E001"
