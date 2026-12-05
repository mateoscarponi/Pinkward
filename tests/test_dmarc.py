"""DMARC aggregate reports (ADR 0012): the parser and its limits, verified domains only, senders,
the guided path, findings, the mailbox and the pages. Every report is synthetic: documentation
names and addresses only, and nothing leaves the test."""

import gzip
import io
import zipfile
from datetime import timedelta

import pytest
import yaml
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from dmarc import findings, mailbox, path, reports, services, tasks, training
from dmarc.models import MailboxRun, MailDomain, Record, Report, ReportImport, SenderDecision
from dmarc.senders import analyze
from inventory.models import Asset
from knowledge import checks as knowledge_checks
from knowledge.mail_senders import MAIL_SENDERS_FILE, get_catalog, parse
from knowledge.schema import SchemaError
from orgs.models import Membership
from posture import checks as posture_checks
from posture.models import CheckResult
from posture.signals import checks_finished
from remediation.models import Finding
from scopes.models import Scope
from tests.test_inventory_import import verified_scope

DOMAIN = "example.com"
NOW_RECORD = "v=DMARC1; p=none; rua=mailto:dmarc@example.com"


# --- Helpers --------------------------------------------------------------------------------------


def xml(
    *,
    domain=DOMAIN,
    report_id="r-1",
    reporter="Example Receiver",
    begin=None,
    end=None,
    rows="",
    policy="<p>none</p>",
    namespace="",
    extra="",
    email="dmarc@receiver.example.org",
):
    now = timezone.now()
    begin = begin if begin is not None else int((now - timedelta(days=1)).timestamp())
    end = end if end is not None else int(now.timestamp())
    space = f' xmlns="{namespace}"' if namespace else ""
    return (
        f'<?xml version="1.0"?>{extra}<feedback{space}><report_metadata>'
        f"<org_name>{reporter}</org_name><email>{email}</email>"
        f"<report_id>{report_id}</report_id><date_range><begin>{begin}</begin>"
        f"<end>{end}</end></date_range></report_metadata>"
        f"<policy_published><domain>{domain}</domain>{policy}</policy_published>{rows}"
        "</feedback>"
    ).encode()


def row(
    ip="203.0.113.200", count=5, dkim="fail", spf="fail", disposition="none", auth="", reason=""
):
    return (
        f"<record><row><source_ip>{ip}</source_ip><count>{count}</count><policy_evaluated>"
        f"<disposition>{disposition}</disposition><dkim>{dkim}</dkim><spf>{spf}</spf>{reason}"
        f"</policy_evaluated></row><identifiers><header_from>{DOMAIN}</header_from>"
        f"</identifiers><auth_results>{auth}</auth_results></record>"
    )


def zipped(*members):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members:
            archive.writestr(name, content)
    return buffer.getvalue()


@pytest.fixture
def org(member):
    user, organization, _ = member(role=Membership.Role.ADMIN)
    verified_scope(organization, DOMAIN, kind=Scope.Kind.DOMAIN)
    verified_scope(organization, "192.0.2.0/24")
    verified_scope(organization, "198.51.100.0/24")
    organization.user = user
    return organization


def posture_record(organization, record=NOW_RECORD, status=CheckResult.Status.WARN, when=None):
    when = when or timezone.now()
    asset, _ = Asset.objects.get_or_create(
        organization=organization,
        kind=Asset.Kind.DOMAIN,
        identifier=DOMAIN,
        defaults={"status": Asset.Status.CONFIRMED, "first_seen": when, "last_seen": when},
    )
    result, _ = CheckResult.objects.update_or_create(
        asset=asset,
        check_id="dmarc",
        defaults={
            "organization": organization,
            "status": status,
            "summary": "DMARC",
            "evidence": {"record": record} if record else {},
            "checked_at": when,
        },
    )
    return result


@pytest.fixture
def trained(member):
    """The logistics training scenario's scopes, posture record and 14 days of reports."""
    user, organization, _ = member(role=Membership.Role.ADMIN, is_training=True)
    verified_scope(organization, DOMAIN, kind=Scope.Kind.DOMAIN)
    verified_scope(organization, "192.0.2.0/24")
    verified_scope(organization, "198.51.100.0/24")
    posture_record(organization)
    now = timezone.now()
    Asset.objects.create(
        organization=organization,
        kind=Asset.Kind.SERVICE,
        identifier="192.0.2.25:25",
        ip="192.0.2.25",
        port=25,
        hostname="mx.example.com",
        first_seen=now,
        last_seen=now,
    )
    assert training.record_training_reports(organization, user)
    organization.user = user
    return organization


def mail_domain(organization):
    return MailDomain.objects.get(organization=organization, name=DOMAIN)


def senders_by_key(organization):
    return {sender.key: sender for sender in analyze(mail_domain(organization)).senders}


# --- The catalog of mail services -----------------------------------------------------------------


def _raw():
    return yaml.safe_load(MAIL_SENDERS_FILE.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda d: d.update(extra=1), "unknown keys"),
        (lambda d: d.update(version=2), "version"),
        (lambda d: d.update(services=[]), "non-empty list"),
        (lambda d: d["services"].append("text"), "invalid service entry"),
        (lambda d: d["services"][0].update(name=" "), "needs a name"),
        (lambda d: d["services"][0].update(hint=""), "hint"),
        (lambda d: d["services"][0].update(training="yes"), "true or false"),
        (lambda d: d["services"][0].update(domains=[]), "domains must be"),
        (lambda d: d["services"][0].update(domains=["Not A Domain"]), "invalid domain"),
        (lambda d: d["services"][1]["domains"].append("gappssmtp.com"), "listed twice"),
        (lambda d: d["services"][0].update(domains=["mail.example.org"]), "documentation"),
        (lambda d: d["services"][-1].update(training=False), "documentation"),
    ],
)
def test_mail_services_are_validated(change, message):
    data = _raw()
    change(data)
    with pytest.raises(SchemaError, match=message):
        parse(data)
    with pytest.raises(SchemaError, match="mapping"):
        parse([])


def test_system_check_reports_invalid_mail_services(monkeypatch):
    def broken():
        raise SchemaError("mail_senders.yaml: bad")

    monkeypatch.setattr(knowledge_checks, "load_mail_senders", broken)
    errors = knowledge_checks.knowledge_base_is_valid()
    assert [error.id for error in errors] == ["knowledge.E006"]


def test_known_services_are_named_and_training_ones_only_in_training():
    catalog = get_catalog()
    assert catalog.service_for(["", "contoso.onmicrosoft.com"]).name == "Microsoft 365"
    assert catalog.service_for(["bounce.mailer.example.org"]) is None
    service = catalog.service_for(["bounce.mailer.example.org"], training=True)
    assert service.name == "Example Newsletter Service (training)"
    assert catalog.service_for(["notonmicrosoft.com"]) is None


# --- Reading files --------------------------------------------------------------------------------


def test_reads_both_report_formats_and_their_packaging():
    begin = timezone.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=2)
    for receiver in (0, 1):
        report_id, document = training.report_xml(receiver, 2, begin)
        name, packed = training._packed(receiver, report_id, document)
        found, errors = reports.read(packed, name)
        assert errors == []
        (report,) = found
        assert report.report_id == report_id
        assert report.domain == DOMAIN
        assert report.begin == begin
        assert report.policy["p"] == "none"
    assert report.policy["pct"] == 100  # the RFC 7489 receiver
    first, _ = reports.read(training._packed(0, "x", training.report_xml(0, 2, begin)[1])[1])
    assert first[0].policy["testing"] == "n"  # the RFC 9990 receiver
    rows = {row.source_ip: row for row in first[0].records}
    assert rows["192.0.2.25"].passed
    assert rows["192.0.2.25"].signed_by == ("example.com", "selector1")
    assert rows["203.0.113.120"].forwarded
    assert rows["203.0.113.120"].reasons[0]["type"] == "mailing_list"
    assert not rows["203.0.113.200"].passed
    assert rows["203.0.113.200"].spf_domain == DOMAIN
    assert rows["203.0.113.200"].spf_result == "fail"


@pytest.mark.parametrize(
    "extra",
    [
        '<!DOCTYPE feedback [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>',
        '<!DOCTYPE feedback [<!ENTITY secret SYSTEM "file:///etc/passwd">]>',
        "<!DOCTYPE feedback>",
    ],
)
def test_document_types_and_entities_are_refused(extra):
    found, errors = reports.read(xml(extra=extra), "attack.xml")
    assert found == []
    assert errors == ["attack.xml: it declares a document type or entities, which are refused"]


def test_compressed_files_cannot_grow_past_the_limit(settings):
    settings.DMARC_MAX_XML_BYTES = 4096
    bomb = gzip.compress(b"<" + b" " * 100_000)
    assert len(bomb) < 4096
    found, errors = reports.read(bomb, "bomb.xml.gz")
    assert found == []
    assert "larger than" in errors[0]
    assert "once decompressed" in errors[0]
    found, errors = reports.read(zipped(("bomb.xml", b"<" + b" " * 100_000)), "bomb.zip")
    assert "bomb.xml is larger than" in errors[0]
    plain = b"<" + b" " * 5000
    assert "larger than" in reports.read(plain, "big.xml")[1][0]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"\x1f\x8b\x09" + b"\x00" * 20, "not a valid gzip file"),
        (gzip.compress(xml())[:-12], "cut short"),
        (b"PK\x03\x04 not really a zip", "not a zip file that can be read"),
        (zipped(("notes.txt", b"hello")), "holds no XML file"),
        (zipped(("inner.xml.gz", b"x")), "archive inside the archive"),
        (zipped(*((f"{n}.xml", b"<a/>") for n in range(11))), "at most 10 are read"),
        (b"%PDF-1.7", "not XML, gzip or zip"),
        (b"<html><body>hi</body></html>", "not a DMARC aggregate report"),
        (b"<feedback><unclosed></feedback>", "not well-formed"),
        (xml(report_id=""), "no reporter or no report id"),
        (xml(domain="not a domain!"), "no valid domain"),
        (xml(begin=200, end=100), "no valid date range"),
        (xml(end=4_102_444_800), "no valid date range"),
        (xml(begin="soon"), "no valid date range"),
    ],
)
def test_unusable_files_are_refused_with_a_reason(data, message):
    found, errors = reports.read(data, "upload")
    assert found == []
    assert message in errors[0]


def test_an_encrypted_member_is_refused():
    data = bytearray(zipped(("report.xml", b"<feedback/>")))
    # zipfile cannot write encrypted members: set the "encrypted" flag in both headers.
    data[6] |= 0x1
    data[data.index(b"PK\x01\x02") + 8] |= 0x1
    assert "report.xml is encrypted" in reports.read(bytes(data), "x.zip")[1][0]


def test_a_file_too_large_is_refused_before_reading(settings):
    settings.DMARC_MAX_FILE_BYTES = 100
    assert reports.read(b"<" * 101, "huge.xml")[1] == ["huge.xml: it is larger than 100 bytes"]


def test_too_many_rows_refuse_the_report(settings):
    settings.DMARC_MAX_RECORDS = 1
    found, errors = reports.read(xml(rows=row() + row()), "rows.xml")
    assert found == []
    assert "at most 1 are read" in errors[0]


def test_bad_rows_are_skipped_and_values_validated():
    rows = (
        row(ip="not-an-address")
        + row(count=0)
        + row(count="many")
        + row(
            ip="2001:db8:66::25",
            disposition="bounce",
            reason="<reason><type>invented</type><comment>" + "c" * 300 + "</comment></reason>",
            auth="<dkim><domain>Bücher.example</domain><result>odd</result></dkim>",
        )
    )
    document = xml(
        rows=rows,
        reporter="R" * 300,
        policy="<p>block</p><sp>reject</sp><adkim>s</adkim><pct>150</pct><testing>y</testing>",
        namespace="urn:ietf:params:xml:ns:dmarc-2.0",
    )
    (report,), errors = reports.read(document, "odd.xml")
    assert errors == []
    assert report.skipped_rows == 3
    assert len(report.reporter) == 200
    assert report.policy == {"sp": "reject", "adkim": "s", "testing": "y"}
    (record,) = report.records
    assert record.disposition == ""
    assert record.reasons == [{"type": "other", "comment": "c" * 200}]
    assert record.dkim == [{"domain": "xn--bcher-kva.example", "selector": "", "result": "other"}]
    assert record.spf_domain == ""
    assert record.spf_result == ""
    assert report.reporter_key == "dmarc@receiver.example.org"


# --- Storing: verified domains only ---------------------------------------------------------------


def test_only_reports_about_verified_domains_are_stored(org):
    files = [
        ("ours.xml", xml(report_id="a", rows=row())),
        ("sub.xml.gz", gzip.compress(xml(domain="mail.example.com", report_id="b", rows=row()))),
        ("theirs.xml", xml(domain="example.net", report_id="c", rows=row())),
        ("broken.xml", b"<feedback>"),
    ]
    batch = services.import_files(org, files, user=org.user)
    assert (batch.files, batch.reports, batch.outside_scope) == (4, 2, 1)
    assert batch.errors == ["broken.xml: it is not well-formed XML"]
    assert not Report.objects.filter(domain__name="example.net").exists()
    sub = MailDomain.objects.get(organization=org, name="mail.example.com")
    assert sub.scope.value == DOMAIN
    assert sub.first_report_at is not None
    again = services.import_files(org, files[:1], user=org.user)
    assert (again.reports, again.duplicates) == (0, 1)
    event = AuditEvent.objects.filter(action="dmarc.import").first()
    assert event.details["reports"] == 0
    assert event.details["duplicates"] == 1


def test_a_report_stored_at_the_same_moment_counts_as_a_duplicate(org, monkeypatch):
    services.import_files(org, [("a.xml", xml(rows=row()))])
    parsed = reports.parse(xml(rows=row()))
    monkeypatch.setattr(Report.objects, "filter", lambda *args, **kwargs: Report.objects.none())
    assert services.store(org, parsed).duplicate


def test_an_expired_domain_stores_nothing(org):
    Scope.objects.filter(organization=org, kind=Scope.Kind.DOMAIN).update(
        verified_until=timezone.now() - timedelta(days=1)
    )
    batch = services.import_files(org, [("a.xml", xml(rows=row()))])
    assert batch.outside_scope == 1
    assert not Report.objects.exists()


# --- Senders, the path and the findings -----------------------------------------------------------


def test_training_reports_tell_who_sends_in_the_domains_name(trained):
    found = senders_by_key(trained)
    assert found["ip:192.0.2.25"].status == "passing"
    assert found["ip:192.0.2.25"].label == "mx.example.com (192.0.2.25)"
    invoicing = found["ip:198.51.100.21"]
    assert invoicing.status == "failing"
    assert invoicing.own
    assert invoicing.what_fails == "DKIM and SPF"
    newsletter = found["dkim:mailer.example.org"]
    assert newsletter.status == "unrecognized"
    assert newsletter.service.name == "Example Newsletter Service (training)"
    assert newsletter.needs_decision
    assert found["spf:lists.example.org"].status == "forwarded"
    assert found["ip:203.0.113.200"].needs_decision
    ipv6 = found["ip:2001:db8:66::25"]
    assert ipv6.status == "not_yours"
    assert not ipv6.needs_decision
    analysis = analyze(mail_domain(trained))
    assert analysis.coverage_days == 14
    assert analysis.reporters == ["Example Mail Receiver", "Example Webmail"]
    assert analysis.forged_delivered == sum(s.delivered for s in analysis.forged)
    assert {s.key for s in analysis.forged} == {
        "dkim:mailer.example.org",
        "ip:203.0.113.200",
        "ip:2001:db8:66::25",
    }
    assert analysis.groups()[0][1] == "Yours, but failing"


def test_training_path_stops_at_fixing_own_senders(trained):
    _, guided = services.overview(mail_domain(trained))
    assert guided.current == "fix"
    assert guided.number == 3
    assert [step.state for step in guided.steps] == [
        "done",
        "done",
        "current",
        "todo",
        "todo",
        "todo",
    ]
    assert guided.level == "none"
    assert not guided.enforced
    assert not guided.ready
    assert guided.proposed == "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"
    assert len(guided.blockers) == 2
    assert "1 sender of yours fails DMARC (198.51.100.21). Fix it first" in guided.blockers[0]
    assert "2 senders nobody recognized" in guided.blockers[1]


def test_training_findings_follow_the_explainable_model(trained):
    domain = mail_domain(trained)
    spoofing = Finding.objects.get(fingerprint_id=findings.key(findings.SPOOFING, domain))
    failing = Finding.objects.get(fingerprint_id=findings.key(findings.FAILING, domain))
    assert spoofing.title == "Forged mail in your name was delivered: example.com"
    assert spoofing.priority == "urgent"
    assert spoofing.decision["base_priority"] == "planned"
    assert [c["rule"] for c in spoofing.decision["combinations"]] == [
        "forged-mail-delivered-without-enforcement"
    ]
    assert spoofing.change["signals"] == {"enforced": False}
    assert "Your policy does not ask receivers to stop it yet." in spoofing.change["text"]
    assert failing.priority == "planned"
    assert "198.51.100.21 (0 % of" in failing.change["text"]
    assert failing.steps.count() == 3
    assert spoofing.asset.identifier == DOMAIN


def test_people_decide_which_senders_are_theirs(client, trained):
    client.force_login(trained.user)
    domain = mail_domain(trained)
    url = reverse("dmarc:decide", args=[trained.slug, domain.pk])
    response = client.post(
        url, {"sender": "dkim:mailer.example.org", "verdict": "ours", "note": " Our  newsletter "}
    )
    assert response.status_code == 302
    assert response.url.endswith("#senders")
    decision = SenderDecision.objects.get(domain=domain, sender="dkim:mailer.example.org")
    assert decision.note == "Our newsletter"
    assert decision.decided_by == trained.user
    client.post(url, {"sender": "ip:203.0.113.200", "verdict": "not_ours"})
    found = senders_by_key(trained)
    assert found["dkim:mailer.example.org"].status == "failing"
    assert found["ip:203.0.113.200"].status == "not_yours"
    failing = Finding.objects.get(fingerprint_id=findings.key(findings.FAILING, domain))
    assert "2 senders of yours" in failing.change["text"]
    _, guided = services.overview(domain)
    assert len(guided.blockers) == 1  # nothing left to decide
    assert AuditEvent.objects.filter(action="dmarc.sender_decided").count() == 2
    client.post(url, {"sender": "dkim:mailer.example.org", "verdict": "clear"})
    assert senders_by_key(trained)["dkim:mailer.example.org"].status == "unrecognized"


def test_a_decision_must_be_readable(client, trained):
    client.force_login(trained.user)
    url = reverse("dmarc:decide", args=[trained.slug, mail_domain(trained).pk])
    for data in ({"sender": "x:1", "verdict": "ours"}, {"sender": "ip:1", "verdict": "maybe"}):
        response = client.post(url, data, follow=True)
        assert "could not be read" in response.content.decode()
    assert not SenderDecision.objects.exclude(sender="ip:2001:db8:66::25").exists()


def test_findings_close_when_the_reports_show_no_problem(trained):
    domain = mail_domain(trained)
    for key in ("dkim:mailer.example.org", "ip:203.0.113.200", "ip:2001:db8:66::25"):
        SenderDecision.objects.update_or_create(
            domain=domain,
            sender=key,
            defaults={"verdict": "ours", "decided_at": timezone.now()},
        )
    Record.objects.filter(report__domain=domain, source_ip__in=["198.51.100.21"]).update(
        passed=True
    )
    Record.objects.filter(
        report__domain=domain,
        source_ip__in=["203.0.113.50", "203.0.113.200", "2001:db8:66::25"],
    ).update(passed=True)
    assert services.refresh(trained)["resolved"] == 2
    resolved = Finding.objects.filter(organization=trained, status=Finding.Status.RESOLVED)
    assert set(resolved.values_list("resolution", flat=True)) == {
        "No forged mail in your name was delivered in the last 14 days.",
        "Every sender of yours passed DMARC in the last 14 days.",
    }
    Record.objects.filter(report__domain=domain, source_ip="203.0.113.200").update(passed=False)
    SenderDecision.objects.filter(sender="ip:203.0.113.200").delete()
    assert services.refresh(trained)["reopened"] == 1


def test_without_reports_in_the_window_findings_stay_as_they_are(trained):
    domain = mail_domain(trained)
    later = timezone.now() + timedelta(days=30)
    assert findings.sync(domain, analyze(domain, now=later), services.overview(domain)[1]) == {}
    _, guided = services.overview(domain, now=later)
    assert guided.blockers[0].startswith("No report arrived in the last 14 days")


def test_an_enforced_policy_changes_both_priorities(trained):
    domain = mail_domain(trained)
    result = posture_record(trained, "v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
    checks_finished.send(
        sender=CheckResult, organization=trained, results=[result], checked_at=timezone.now()
    )
    spoofing = Finding.objects.get(fingerprint_id=findings.key(findings.SPOOFING, domain))
    failing = Finding.objects.get(fingerprint_id=findings.key(findings.FAILING, domain))
    assert spoofing.priority == "planned"
    assert "some delivered it anyway" in spoofing.change["text"]
    assert failing.priority == "urgent"
    assert [c["rule"] for c in failing.decision["combinations"]] == [
        "own-mail-failing-under-enforcement"
    ]
    assert "Receivers put that mail in spam or refuse it." in failing.change["text"]
    _, guided = services.overview(domain)
    assert guided.current == "done"
    assert all(step.state == "done" for step in guided.steps)


def test_a_posture_run_without_dmarc_or_reports_changes_nothing(org, monkeypatch):
    from dmarc.receivers import refresh_after_posture

    result = posture_record(org)
    calls = []
    monkeypatch.setattr(services, "refresh", lambda *a, **k: calls.append(a))
    other = CheckResult(check_id="spf")
    refresh_after_posture(CheckResult, organization=org, results=[other], checked_at=None)
    refresh_after_posture(CheckResult, organization=org, results=[result], checked_at=None)
    assert calls == []


def test_a_failing_refresh_never_breaks_the_posture_run(trained, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("broken")

    monkeypatch.setattr(services, "refresh", broken)
    result = posture_record(trained)
    checks_finished.send(
        sender=CheckResult, organization=trained, results=[result], checked_at=timezone.now()
    )


def _with_reports(org, *, days, policy="none", reporters=2, failing=False, extra=""):
    """Daily reports for ``days`` days: the mail server passes; an own server may fail."""
    today = timezone.now().replace(hour=0, minute=0, second=0, microsecond=0)
    files = []
    auth = "<dkim><domain>example.com</domain><selector>s1</selector><result>pass</result></dkim>"
    for day in range(days, 0, -1):
        begin = today - timedelta(days=day)
        rows = row(ip="192.0.2.25", count=100, dkim="pass", spf="pass", auth=auth)
        if failing:
            rows += row(ip="198.51.100.21", count=10)
        for number in range(reporters):
            document = xml(
                report_id=f"{number}-{day}",
                reporter=f"Receiver {number}",
                email=f"dmarc@receiver{number}.example.org",
                begin=int(begin.timestamp()),
                end=int((begin + timedelta(days=1)).timestamp()),
                rows=rows + extra,
                policy=f"<p>{policy}</p>",
            )
            files.append((f"{number}-{day}.xml", document))
    services.import_files(org, files)
    return mail_domain(org)


def test_the_path_from_none_to_reject(org):
    domain = _with_reports(org, days=14)
    posture_record(org, "v=DMARC1; p=none; rua=mailto:r@example.com; ruf=mailto:f@example.com")
    _, guided = services.overview(domain)
    assert guided.current == "quarantine"
    assert guided.ready
    assert guided.proposed == (
        "v=DMARC1; p=quarantine; rua=mailto:r@example.com; ruf=mailto:f@example.com"
    )
    posture_record(org, "v=DMARC1; p=quarantine; rua=mailto:r@example.com")
    _, guided = services.overview(domain)
    assert guided.current == "reject"
    assert guided.blockers == ["The reports show quarantine for 0 days: wait for at least 14."]
    Report.objects.filter(domain=domain).update(policy={"p": "quarantine"})
    _, guided = services.overview(domain)
    assert guided.ready
    assert guided.proposed == "v=DMARC1; p=reject; rua=mailto:r@example.com"


def test_the_path_asks_for_enough_evidence(org):
    domain = _with_reports(org, days=3, reporters=1, failing=True)
    posture_record(org)
    _, guided = services.overview(domain)
    assert guided.current == "fix"
    assert guided.blockers[:2] == [
        "The reports cover 3 days: wait until they cover at least 14.",
        "The reports come from 1 receiver: wait for at least 2, so that no single report decides.",
    ]
    assert "198.51.100.21" in guided.blockers[2]


@pytest.mark.parametrize(
    ("record", "status", "current", "proposed"),
    [
        (None, None, "publish", ""),
        ("", CheckResult.Status.FAIL, "publish", "v=DMARC1; p=none; rua=mailto:dmarc-reports@"),
        ("v=DMARC1; p=none", CheckResult.Status.WARN, "reports", "v=DMARC1; p=none; rua="),
        (NOW_RECORD, CheckResult.Status.WARN, "reports", ""),
    ],
)
def test_the_first_steps(org, record, status, current, proposed):
    domain = services.ensure_domains(org)[0]
    if status is not None:
        posture_record(org, record, status=status)
    _, guided = services.overview(domain)
    assert guided.current == current
    assert guided.proposed.startswith(proposed)
    if status is None:
        assert "have not read this domain" in guided.blockers[0]


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        ({"p": "reject"}, "reject"),
        ({"p": "reject", "t": "y"}, "quarantine"),
        ({"p": "quarantine", "testing": "y"}, "none"),
        ({"p": "quarantine", "pct": "50"}, "none"),
        ({"p": "quarantine", "pct": 100}, "quarantine"),
        ({"p": "quarantine", "pct": "lots"}, "quarantine"),
        ({"p": "block"}, "none"),
        ({}, "none"),
    ],
)
def test_the_level_receivers_apply(policy, expected):
    assert path.level(policy) == expected


def test_records_are_read_and_rewritten_tag_by_tag():
    record = "v=DMARC1;p=none; pct=20; t=y; rua=mailto:Reports@Example.com; bad; fo=1"
    assert path.record_policy(record) == {"p": "none", "pct": "20", "t": "y"}
    assert path.proposed(record, "quarantine") == (
        "v=DMARC1; p=quarantine; rua=mailto:Reports@Example.com; fo=1"
    )


def test_retention_deletes_old_reports_and_the_daily_job_refreshes(trained, settings):
    settings.DMARC_RETENTION_DAYS = 30
    old = Report.objects.filter(organization=trained).first()
    old.end = timezone.now() - timedelta(days=31)
    old.save(update_fields=["end"])
    assert tasks.refresh() == "1 organizations refreshed, 1 old reports deleted"


def test_the_daily_job_survives_a_broken_organization(trained, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("broken")

    monkeypatch.setattr(services, "refresh", broken)
    assert services.refresh_all() == 0


# --- The mailbox ----------------------------------------------------------------------------------


def message(*attachments, subject="Report domain: example.com"):
    from email.message import EmailMessage

    mail = EmailMessage()
    mail["From"] = "dmarc@receiver.example.org"
    mail["To"] = "dmarc@example.com"
    mail["Subject"] = subject
    mail.set_content("A DMARC aggregate report.")
    for name, content, kind in attachments:
        maintype, subtype = kind.split("/")
        mail.add_attachment(content, maintype=maintype, subtype=subtype, filename=name or None)
    return mail.as_bytes()


class FakeImap:
    """An IMAP server that answers from a dictionary of messages and records what it is told."""

    def __init__(self, messages, *, login="OK", sizes=None):
        self.messages = messages
        self.login_status = login
        self.sizes = sizes or {}
        self.calls = []

    def login(self, user, password):
        self.calls.append(("login", user))
        return self.login_status, [b""]

    def select(self, folder):
        self.calls.append(("select", folder))
        return "OK", [b"1"]

    def uid(self, command, *args):
        self.calls.append((command, *args))
        if command == "SEARCH":
            return "OK", [b" ".join(self.messages)]
        uid = args[0]
        if command == "FETCH" and args[1] == "(RFC822.SIZE)":
            size = self.sizes.get(uid, len(self.messages[uid]))
            return "OK", [b"%s (UID %s RFC822.SIZE %d)" % (uid, uid, size)]
        if command == "FETCH":
            return "OK", [(b"%s (UID %s BODY[] {1})" % (uid, uid), self.messages[uid]), b")"]
        return "OK", [b""]

    def logout(self):
        self.calls.append(("logout",))


@pytest.fixture
def imap(settings):
    settings.DMARC_IMAP_HOST = "imap.example.org"
    settings.DMARC_IMAP_USER = "dmarc@example.com"
    settings.DMARC_IMAP_PASSWORD = "training-only-password"


def test_the_mailbox_is_off_without_settings(settings):
    settings.DMARC_IMAP_HOST = ""
    assert mailbox.read(opener=lambda: pytest.fail("no connection")) is None
    assert tasks.read_mailbox() == "off"


def test_the_mailbox_routes_reports_and_never_deletes(imap, org, member, monkeypatch):
    _, training_org, _ = member(is_training=True)
    verified_scope(training_org, DOMAIN, kind=Scope.Kind.DOMAIN)
    report = gzip.compress(xml(report_id="m-1", rows=row()))
    other = zipped(("r.xml", xml(domain="example.net", report_id="m-2", rows=row())))
    server = FakeImap(
        {
            b"1": message(("example.com!r.xml.gz", report, "application/gzip")),
            b"2": message(("other.zip", other, "application/zip")),
            b"3": message(),
            b"4": message(("too-big.xml", b"<feedback/>", "application/xml")),
            b"5": message(("example.com!r.xml.gz", report, "application/gzip")),
        },
        sizes={b"4": 50 * 1024 * 1024},
    )
    run = mailbox.read(opener=lambda: server)
    assert (run.messages, run.attachments, run.reports, run.duplicates, run.unmatched) == (
        4,
        3,
        1,
        1,
        1,
    )
    assert run.errors == ["A message larger than the limit was marked as read and skipped."]
    stored = [c for c in server.calls if c[0] == "STORE"]
    assert stored == [
        ("STORE", uid, "+FLAGS", "(\\Seen)") for uid in (b"1", b"2", b"3", b"4", b"5")
    ]
    assert not [c for c in server.calls if c[0] in ("EXPUNGE", "DELETE", "COPY", "MOVE")]
    assert all(
        "BODY[]" not in str(c) for c in server.calls
    )  # only BODY.PEEK[]: nothing is marked by reading
    assert server.calls[-1] == ("logout",)
    assert Report.objects.filter(organization=org).count() == 1
    assert not Report.objects.filter(organization=training_org).exists()
    batch = ReportImport.objects.get(organization=org)
    assert batch.source == ReportImport.Source.MAILBOX
    assert (batch.reports, batch.duplicates) == (1, 1)
    assert AuditEvent.objects.filter(action="dmarc.mailbox").count() == 1
    monkeypatch.setattr(mailbox, "connect", lambda: FakeImap({}))
    assert tasks.read_mailbox() == "0 messages, 0 reports, 0 errors"


@pytest.mark.parametrize(
    ("opener", "error"),
    [
        (lambda: FakeImap({}, login="NO"), "The mailbox could not be read: login refused."),
        (
            lambda: (_ for _ in ()).throw(ConnectionRefusedError("details")),
            "The mailbox could not be read: ConnectionRefusedError.",
        ),
    ],
)
def test_mailbox_errors_keep_their_kind_only(db, imap, opener, error):
    run = mailbox.read(opener=opener)
    assert run.errors == [error]
    assert run.finished_at is not None
    assert "training-only-password" not in str(MailboxRun.objects.values_list("errors"))


def test_attachments_are_found_by_name_or_type():
    raw = message(
        ("report.xml.gz", b"gz", "application/octet-stream"),
        ("", b"<feedback/>", "text/xml"),
        ("picture.png", b"png", "image/png"),
    )
    assert mailbox.attachments(raw) == [("report.xml.gz", b"gz"), ("attachment", b"<feedback/>")]


def test_the_default_connection_uses_verified_tls(imap, monkeypatch):
    seen = {}

    class Connection:
        def __init__(self, host, port, *, ssl_context, timeout):
            seen.update(host=host, port=port, context=ssl_context, timeout=timeout)

    monkeypatch.setattr(mailbox.imaplib, "IMAP4_SSL", Connection)
    mailbox.connect()
    assert seen["host"] == "imap.example.org"
    assert seen["port"] == 993
    assert seen["context"].check_hostname
    assert seen["timeout"] == 30.0


# --- Pages ----------------------------------------------------------------------------------------


def test_the_overview_lists_domains_and_imports(client, trained):
    client.force_login(trained.user)
    response = client.get(reverse("dmarc:overview", args=[trained.slug]))
    page = response.content.decode()
    assert response.status_code == 200
    assert "Mail in your name" in page
    assert "Step 3 of 6: Fix your own senders" in page
    assert "Forged mail delivered" in page
    assert "Training data" in page
    assert "Upload reports" in page
    assert "DMARC_IMAP_HOST" in page  # the mailbox is off
    assert 'aria-current="page">Mail in your name' in page


def test_the_overview_says_to_verify_a_domain_first(client, member):
    user, organization, _ = member()
    client.force_login(user)
    page = client.get(reverse("dmarc:overview", args=[organization.slug])).content.decode()
    assert "Verify a domain first" in page
    assert "Upload reports" not in page


def test_the_overview_shows_when_the_mailbox_was_read(client, trained, imap):
    MailboxRun.objects.create(started_at=timezone.now(), errors=["x"])
    client.force_login(trained.user)
    page = client.get(reverse("dmarc:overview", args=[trained.slug])).content.decode()
    assert "with problems" in page


def test_the_domain_page_shows_the_path_senders_and_reports(client, trained):
    client.force_login(trained.user)
    domain = mail_domain(trained)
    page = client.get(reverse("dmarc:domain", args=[trained.slug, domain.pk])).content.decode()
    assert "The path to stopping forged mail" in page
    assert "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com" in page
    assert "Known service: Example Newsletter Service (training)" in page
    assert "mx.example.com (192.0.2.25)" in page
    assert "We send no mail over IPv6." in page
    assert "Example Webmail" in page
    assert "Forged mail in your name was delivered: example.com" in page
    tile = page[page.index("Messages, last") :]
    stat = tile[tile.index('<span class="stat">') + 19 : tile.index("</span>", tile.index("stat"))]
    assert "," in stat  # thousands carry a separator
    # A sender already yours (here the mail server) offers "Not yours" only.
    row = page[page.index("mx.example.com (192.0.2.25)") :]
    row = row[: row.index("</tr>")]
    assert 'value="not_ours"' in row
    assert 'value="ours"' not in row


def test_the_report_page_shows_its_rows(client, trained):
    client.force_login(trained.user)
    report = Report.objects.filter(organization=trained, reporter="Example Mail Receiver").first()
    page = client.get(reverse("dmarc:report", args=[trained.slug, report.pk])).content.decode()
    assert "Report from Example Mail Receiver" in page
    assert "mailing_list: Mailing list (training)" in page
    assert "selector1" in page


def test_pages_of_another_organization_or_an_expired_domain_are_not_found(client, trained, member):
    user, _, _ = member()
    client.force_login(user)
    report = Report.objects.filter(organization=trained).first()
    assert client.get(reverse("dmarc:report", args=[trained.slug, report.pk])).status_code == 404
    client.force_login(trained.user)
    Scope.objects.filter(organization=trained, kind=Scope.Kind.DOMAIN).update(
        verified_until=timezone.now() - timedelta(days=1)
    )
    domain = mail_domain(trained)
    assert client.get(reverse("dmarc:domain", args=[trained.slug, domain.pk])).status_code == 404
    assert client.get(reverse("dmarc:report", args=[trained.slug, report.pk])).status_code == 404
    page = client.get(reverse("dmarc:overview", args=[trained.slug])).content.decode()
    assert "Verify a domain first" in page


def test_viewers_read_but_cannot_upload_or_decide(client, trained, member):
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=trained)
    client.force_login(viewer)
    domain = mail_domain(trained)
    page = client.get(reverse("dmarc:domain", args=[trained.slug, domain.pk])).content.decode()
    assert "Not yours</button>" not in page
    upload = reverse("dmarc:upload", args=[trained.slug])
    assert client.post(upload, {}).status_code == 403
    decide = reverse("dmarc:decide", args=[trained.slug, domain.pk])
    assert client.post(decide, {"sender": "ip:1", "verdict": "ours"}).status_code == 403


def test_uploading_reports(client, org, settings):
    client.force_login(org.user)
    url = reverse("dmarc:upload", args=[org.slug])
    response = client.post(url, {}, follow=True)
    assert "Choose at least one report file" in response.content.decode()
    files = [
        io.BytesIO(gzip.compress(xml(report_id="u-1", rows=row()))),
        io.BytesIO(xml(domain="example.net", report_id="u-2")),
        io.BytesIO(b"not a report"),
    ]
    for number, upload in enumerate(files):
        upload.name = f"file{number}.xml"
    response = client.post(url, {"reports": files}, follow=True)
    page = response.content.decode()
    assert "1 new report stored; 1 about domains you have not verified, not stored." in page
    assert "1 could not be read: file2.xml: it is not XML, gzip or zip" in page
    again = io.BytesIO(gzip.compress(xml(report_id="u-1", rows=row())))
    again.name = "again.xml.gz"
    page = client.post(url, {"reports": [again]}, follow=True).content.decode()
    assert "0 new reports stored; 1 already here." in page
    settings.DMARC_MAX_FILES_PER_UPLOAD = 1
    many = [io.BytesIO(b"<a/>"), io.BytesIO(b"<b/>")]
    for number, upload in enumerate(many):
        upload.name = f"m{number}.xml"
    page = client.post(url, {"reports": many}, follow=True).content.decode()
    assert "Upload at most 1 files at a time." in page


def test_uploads_are_rate_limited(client, org, monkeypatch):
    from core import ratelimit

    monkeypatch.setattr(ratelimit, "hit", lambda *args, **kwargs: False)
    client.force_login(org.user)
    upload = io.BytesIO(xml(rows=row()))
    upload.name = "a.xml"
    page = client.post(
        reverse("dmarc:upload", args=[org.slug]), {"reports": [upload]}, follow=True
    ).content.decode()
    assert "Too many uploads" in page
    assert not Report.objects.exists()


def test_the_finding_links_to_the_senders(client, trained):
    client.force_login(trained.user)
    domain = mail_domain(trained)
    finding = Finding.objects.get(fingerprint_id=findings.key(findings.SPOOFING, domain))
    page = client.get(
        reverse("remediation:detail", args=[trained.slug, finding.pk])
    ).content.decode()
    assert reverse("dmarc:domain", args=[trained.slug, domain.pk]) in page
    assert "Prepare a notice" not in page


# --- Training data and the posture check ----------------------------------------------------------


def test_training_reports_load_once_and_fill_in_new_days(trained):
    assert not training.record_training_reports(trained, trained.user)
    later = timezone.now() + timedelta(days=2)
    assert len(training.training_files(trained, now=later)) == 4
    assert training.record_training_reports(trained, trained.user, now=later)
    assert Report.objects.filter(organization=trained).count() == 32


def test_local_mode_and_the_history_load_the_reports(make_user):
    from core import local_mode
    from inventory.management.commands.load_training_data import DEFAULT_NAMES

    user = make_user(username="trainer")
    call_command("load_training_data", username="trainer", history=True)
    organization = MailDomain.objects.get(name=DOMAIN).organization
    assert organization.name == DEFAULT_NAMES["logistics"]
    assert Report.objects.filter(organization=organization).count() == 28
    local_mode._add_dmarc(user)
    assert ReportImport.objects.filter(organization=organization).count() == 1


@pytest.mark.parametrize(
    ("record", "status", "summary"),
    [
        ("v=DMARC1; p=reject; t=y", posture_checks.WARN, "treat p=reject as p=quarantine"),
        ("v=DMARC1; p=quarantine; t=y", posture_checks.WARN, "treat p=quarantine as p=none"),
        ("v=DMARC1; p=reject; t=n", posture_checks.PASS, "reject forged mail"),
    ],
)
def test_the_posture_check_reads_testing_mode(record, status, summary):
    def lookup(name, rdtype):
        return [record] if name == "_dmarc.example.com" else []

    result = posture_checks.check_dmarc(DOMAIN, lookup)
    assert result.status == status
    assert summary in result.summary
    assert posture_checks.SOURCES[result.check.source] == ("https://www.rfc-editor.org/rfc/rfc9989")
