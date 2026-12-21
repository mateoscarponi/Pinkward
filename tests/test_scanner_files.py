"""Files of scanners the owner ran: what is taken, what is refused and what is never kept."""

import io
import json
from datetime import UTC, datetime, timedelta

import pytest
from django.apps import apps
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone

from cloud.models import CloudAccount
from inventory import scanners
from inventory.importers import ImportFormatError
from inventory.models import Asset, ImportBatch, Observation
from inventory.services import run_import
from orgs.models import Membership
from remediation import lifecycle
from remediation import services as remediation
from remediation.models import Finding
from tests.test_inventory_import import verified_scope
from validation import engine
from vulns.models import KevEntry

pytestmark = pytest.mark.django_db
SECRET = "hunter2-do-not-keep"


def nuclei(template="git-config", day=1, **changes):
    """One line as nuclei 3.11.1 writes it, with the fields that must not be kept."""
    info = {
        "name": "Git Configuration - Detect",
        "author": ["someone"],
        "severity": "medium",
        "description": SECRET,
        "remediation": "Remove the folder from the site.",
        **changes.pop("info", {}),
    }
    return {
        "template-id": template,
        "info": info,
        "type": "http",
        "host": "www.example.com",
        "port": "443",
        "scheme": "https",
        "url": "https://www.example.com",
        "matched-at": f"https://user:{SECRET}@www.example.com/.git/config?token={SECRET}",
        "extracted-results": [SECRET],
        "request": f"GET / HTTP/1.1\r\nAuthorization: {SECRET}",
        "response": SECRET,
        "curl-command": f"curl -H 'Authorization: {SECRET}'",
        "meta": {"password": SECRET},
        "ip": "192.0.2.10",
        "timestamp": f"2026-12-{day:02}T10:00:00.123456789-05:00",
        "matcher-status": True,
        **changes,
    }


def lines(*items):
    return "\n".join(json.dumps(item) for item in items)


def load(org, source, text, **options):
    return run_import(org, scanners.PARSERS[source](io.StringIO(text)), source=source, **options)


@pytest.fixture
def org(make_org):
    org = make_org()
    verified_scope(org, "192.0.2.0/24")
    verified_scope(org, "example.com", kind="domain")
    return org


def everything_stored():
    return "\n".join(
        str(row) for model in apps.get_models() for row in model.objects.all().values()
    )


def test_nuclei_opens_a_finding_that_says_who_reported_it(org):
    batch = load(org, "nuclei", lines(nuclei(), nuclei()))
    assert (batch.rows_accepted, batch.findings_opened) == (2, 1)
    finding = Finding.objects.get()
    assert finding.title == "Git Configuration - Detect"
    assert finding.asset.endpoint == "192.0.2.10:443/tcp"
    assert "nuclei reported" in finding.change["text"]
    assert "at /.git/config," in finding.change["text"]
    assert "We did not check it" in finding.change["text"]
    assert finding.verified_fixed_at is None
    assert "Remove the folder" in finding.steps.get(order=2).detail
    assert SECRET not in everything_stored()


def test_the_same_file_twice_and_an_older_one_change_nothing(org):
    text = lines(nuclei(day=10))
    load(org, "nuclei", text)
    finding = Finding.objects.get()
    remediation.report_fixed(finding, user=None)
    again = load(org, "nuclei", text)
    older = load(org, "nuclei", lines(nuclei(day=2)))
    assert again.findings_opened == older.findings_opened == 0
    assert (Asset.objects.count(), Finding.objects.count()) == (1, 1)
    assert Observation.objects.count() == 1
    finding.refresh_from_db()
    assert finding.status == Finding.Status.MITIGATED
    load(org, "nuclei", lines(nuclei(day=12)))
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert "still lists it" in finding.status_note


def test_what_is_not_yours_is_counted_and_never_stored(org):
    other = {"host": "shop.example.net", "matched-at": "https://shop.example.net/"}
    batch = load(
        org,
        "nuclei",
        lines(
            nuclei(ip="203.0.113.7", **other),
            nuclei(ip=None, port=None, **other),
            nuclei(info={"severity": "info"}),
        ),
    )
    assert (batch.rows_out_of_scope, batch.rows_information, batch.rows_accepted) == (2, 1, 0)
    assert not Asset.objects.exists()
    assert "example.net" not in everything_stored()
    assert "203.0.113.7" not in everything_stored()


def test_a_result_about_a_name_belongs_to_the_name(org):
    dns = {"type": "dns", "host": "old.example.com", "matched-at": "old.example.com"}
    load(org, "nuclei", lines(nuclei("dangling-record", ip=None, port=None, scheme=None, **dns)))
    asset = Finding.objects.get().asset
    assert (asset.kind, asset.identifier) == (Asset.Kind.HOSTNAME, "old.example.com")
    assert asset.status == Asset.Status.CONFIRMED


def test_how_serious_the_tool_calls_it_and_known_attacks_raise_the_priority(org):
    KevEntry.objects.create(
        cve_id="CVE-2026-1111",
        date_added=timezone.localdate(),
    )
    flaw = {"classification": {"cve-id": ["cve-2026-1111", "not a cve"]}, "severity": "high"}
    load(org, "nuclei", lines(nuclei(), nuclei("serious", info=flaw)))
    plain, serious = Finding.objects.order_by("priority_rank")
    assert plain.priority == Finding.Priority.MONITOR
    assert serious.priority_rank >= 3
    assert [c["id"] for c in serious.cves] == ["CVE-2026-1111"]
    assert serious.cves[0]["kev"]


def test_only_a_complete_newer_file_closes_and_never_as_verified(org):
    load(org, "nuclei", lines(nuclei(), nuclei("other")))
    load(org, "nuclei", lines(nuclei(day=3)))
    assert Finding.objects.filter(status="open").count() == 2
    broken = load(org, "nuclei", lines(nuclei(day=4)) + "\nnot json", complete_snapshot=True)
    assert broken.findings_resolved == 0
    batch = load(org, "nuclei", lines(nuclei(day=5)), complete_snapshot=True)
    assert batch.findings_resolved == 1
    closed = Finding.objects.get(status="resolved")
    assert closed.verified_fixed_at is None
    assert "does not list it" in closed.resolution
    assert not closed.fixes.get().proven
    back = load(org, "nuclei", lines(nuclei("other", day=6)))
    assert back.findings_reopened == 1


def test_no_retest_can_answer_for_another_tool(org):
    load(org, "nuclei", lines(nuclei()))
    finding = Finding.objects.get()
    with pytest.raises(ValidationError, match="newer file of the tool"):
        engine.retest(finding, user=None)
    lifecycle.schedule_retest(finding, now=timezone.now())
    assert finding.retest_due_at is None


NMAP = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV {SECRET}" start="1796000000" version="7.98"
 xmloutputversion="1.05">
<host endtime="1796000100"><status state="up"/>
<address addr="192.0.2.20" addrtype="ipv4"/><address addr="00:00:5E:00:53:01" addrtype="mac"/>
<hostnames><hostname name="cache.example.com" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="6379"><state state="open"/>
<service name="redis" product="Redis key-value store" version="7.2" method="probed"/>
<script id="x" output="{SECRET}"/></port>
<port protocol="tcp" portid="8443"><state state="open"/>
<service name="https-alt" method="table"/></port>
<port protocol="tcp" portid="22"><state state="closed"/></port>
<port protocol="tcp" portid="99999"><state state="open"/></port>
</ports></host>
<host><address addr="203.0.113.9" addrtype="ipv4"/>
<hostnames><hostname name="fake.example.com" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host>
</nmaprun>"""


def test_nmap_brings_open_services_and_trusts_no_reverse_name(org):
    for _ in range(2):
        batch = load(org, "nmap", NMAP)
        assert (batch.rows_accepted, batch.rows_out_of_scope, batch.rows_invalid) == (2, 1, 1)
    cache, other = Asset.objects.order_by("port")
    assert (cache.product, cache.version) == ("Redis key-value store", "7.2")
    assert cache.last_seen == datetime.fromtimestamp(1796000100, tz=UTC)
    assert other.protocol == ""
    assert Finding.objects.filter(asset=cache).count() == 1
    assert SECRET not in everything_stored()


def prowler(check="s3_bucket_public_access", result="FAIL", account="123456789012", **changes):
    """One finding as Prowler 5.55 writes it in JSON-OCSF."""
    return {
        "message": SECRET,
        "metadata": {"event_code": check, "product": {"name": "Prowler", "version": "5.55.0"}},
        "severity": "Critical",
        "status": "New",
        "status_code": result,
        "status_detail": SECRET,
        "finding_info": {"title": "Buckets are closed", "created_time_dt": "2026-12-01T10:00:00"},
        "remediation": {"desc": "Close them."},
        "resources": [{"name": SECRET, "uid": SECRET, "data": {"password": SECRET}}],
        "cloud": {"provider": "aws", "region": "eu-west-1", "account": {"uid": account}},
        **changes,
    }


@pytest.fixture
def account(org):
    return CloudAccount.objects.create(
        organization=org,
        account_id="123456789012",
        external_id="x",
        verified_at=timezone.now(),
    )


def test_prowler_counts_resources_only_for_connected_accounts(org, account):
    text = json.dumps(
        [
            prowler(),
            prowler(),
            prowler("iam_mfa", "PASS"),
            prowler(account="999999999999"),
            prowler("muted", status="Suppressed"),
        ]
    )
    batch = load(org, "prowler", text)
    assert (batch.findings_opened, batch.rows_out_of_scope, batch.rows_information) == (1, 1, 1)
    finding = Finding.objects.get()
    assert finding.asset.identifier == "aws:123456789012"
    assert "2 resources in eu-west-1" in finding.change["text"]
    assert finding.priority == Finding.Priority.URGENT
    stored = everything_stored()
    assert SECRET not in stored
    assert "999999999999" not in stored
    # A check that passes in a newer report closes it, on the word of the tool.
    newer = {"title": "Buckets are closed", "created_time_dt": "2026-12-02T10:00:00"}
    load(org, "prowler", json.dumps([prowler(result="PASS", finding_info=newer)]))
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert finding.verified_fixed_at is None


def test_prowler_ignores_an_account_that_never_passed_its_test(org, account):
    CloudAccount.objects.update(verified_at=None)
    assert load(org, "prowler", json.dumps([prowler()])).rows_out_of_scope == 1
    assert not Finding.objects.exists()


@pytest.mark.parametrize(
    ("source", "text"),
    [
        ("nuclei", "ip,port\n1,2"),
        ("nuclei", '{"other": 1}'),
        ("nmap", "<nmaprun><host>"),
        ("nmap", "<html></html>"),
        ("nmap", '<!DOCTYPE a [<!ENTITY b "c">]><nmaprun>&b;</nmaprun>'),
        ("prowler", "{}"),
        ("prowler", "[" * 100_000),
        ("prowler", '[{"metadata": []}]'),
        ("prowler", "[1]"),
    ],
)
def test_other_files_are_refused_with_a_plain_message(org, source, text):
    with pytest.raises(ImportFormatError):
        load(org, source, text)
    assert not ImportBatch.objects.exists()


def test_values_of_the_wrong_kind_only_lose_their_line(org):
    odd = [
        {**nuclei(), "info": []},
        {**nuclei(), "template-id": {"a": 1}},
        {**nuclei(), "port": "70000"},
        {**nuclei(), "timestamp": "yesterday"},
        {**nuclei(), "matched-at": "http://[", "host": None, "ip": None},
        nuclei("the-good-one"),
    ]
    batch = load(org, "nuclei", lines(*odd))
    assert batch.rows_invalid == 4
    assert batch.rows_accepted == 2


def test_the_date_of_the_file_is_never_in_the_future(org):
    later = (timezone.now() + timedelta(days=900)).isoformat()
    load(org, "nuclei", lines(nuclei(timestamp=later)))
    assert Finding.objects.get().last_seen <= timezone.now()


def test_the_page_takes_the_file_and_shows_where_a_finding_came_from(client, member):
    user, org, _ = member(role=Membership.Role.ANALYST)
    verified_scope(org, "192.0.2.0/24")
    client.force_login(user)
    page = client.get(reverse("inventory:imports", args=[org.slug])).content.decode()
    assert "-omit-raw" in page
    response = client.post(
        reverse("inventory:import_upload", args=[org.slug]),
        {"source": "nuclei", "file": SimpleUploadedFile("n.jsonl", lines(nuclei()).encode())},
    )
    batch = ImportBatch.objects.get()
    assert response["Location"] == reverse("inventory:batch", args=[org.slug, batch.pk])
    finding = Finding.objects.get()
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "Reported by a tool" in page
    assert response["Location"] in page
    assert "Retest this finding" not in page


def scuba(result="Fail", domain="example.com", day=1, tool="ScubaGear", **changes):
    """The parts of a ScubaResults file that matter, and some that must not be kept."""
    control = {
        "Control ID": "MS.AAD.1.1v1",
        "Requirement": "Legacy sign-in SHALL be blocked &amp; logged.<div>Automated</div>",
        "Result": result,
        "Criticality": "Shall",
        "Details": SECRET,
        **changes,
    }
    odd = [{"Control ID": "MS.AAD.2.1v1", "Result": "N/A"}, {"Result": "Fail"}, None]
    return json.dumps(
        {
            "MetaData": {
                "Tool": tool,
                "DomainName": "example.onmicrosoft.com",
                "DisplayName": SECRET,
                "TimestampZulu": f"2026-12-{day:02}T10:00:00Z",
            },
            "Results": {"AAD": [{"GroupName": "x", "Controls": [control, *odd]}]},
            "Raw": {"spf_records": [{"domain": domain}], "users": [SECRET]},
        }
    )


@pytest.mark.parametrize(
    ("source", "tool"), [("scubagear", "ScubaGear"), ("scubagoggles", "ScubaGoggles")]
)
def test_a_tenant_counts_only_with_a_verified_domain(org, source, tool):
    batch = load(org, source, scuba(tool=tool))
    assert (batch.findings_opened, batch.rows_information, batch.rows_invalid) == (1, 2, 1)
    finding = Finding.objects.get()
    assert finding.asset.identifier == "example.com"
    assert finding.title == "Not met: Legacy sign-in SHALL be blocked & logged."
    assert f"{tool} reported" in finding.change["text"]
    assert SECRET not in everything_stored()
    load(org, source, scuba("Pass", tool=tool, day=2))
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    stranger = load(org, source, scuba(domain="example.net", tool=tool, day=3))
    assert stranger.rows_out_of_scope == 1
    assert "example.net" not in everything_stored()


def test_a_report_of_the_other_tool_is_refused(org):
    with pytest.raises(ImportFormatError, match="ScubaGoggles"):
        load(org, "scubagoggles", scuba())
