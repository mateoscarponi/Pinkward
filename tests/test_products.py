"""The catalogue of products, how versions compare, and the signs products give of themselves."""

import json
from datetime import timedelta

import pytest
from django.utils import timezone

from knowledge import signs, versions
from knowledge.products import get_products, identify, named_in
from knowledge.registry import get_knowledge_base
from knowledge.schema import SchemaError
from vulns import context
from vulns.models import CveContext, KevEntry, KevProduct, SyncRun
from vulns.sync import link_products, referenced_cves, sync_kev

RANGES = [
    {"from": "7.0.0", "before": "7.0.14"},
    {"from": "7.2.0", "before": "7.2.7"},
    {"from": "7.4.0", "upto": "7.4.2"},
]


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("7.2.5", "affected"),
        ("v7.2.6 build1575", "affected"),
        ("7.2.7", "fixed"),
        ("7.4.2", "affected"),
        ("7.4.3", "fixed"),
        ("7.6.0", "fixed"),  # newer than every affected release
        ("7.1.0", "unknown"),  # a line nobody mentions
        ("6.4.0", "unknown"),
        ("7", "unknown"),
        ("", "unknown"),
        ("unknown", "unknown"),
    ],
)
def test_versions_say_fixed_only_with_proof(version, expected):
    assert versions.verdict(version, RANGES) == expected


def test_versions_of_other_shapes():
    asa = [{"from": "9.8.1", "upto": "9.8.4.48"}]
    assert versions.verdict("9.8(4)40", asa) == "affected"
    assert versions.verdict("9.8(4)52", asa) == "fixed"
    pan = [{"from": "10.2.0", "before": "10.2.9-h1"}, {"fix": "10.2.8-h3"}]
    assert versions.verdict("10.2.8-h2", pan) == "affected"
    assert versions.verdict("10.2.8-h3", pan) == "fixed"
    netscaler = [{"from": "14.1", "before": "14.1-8.50"}]
    assert versions.verdict("14.1-4.42", netscaler) == "affected"
    assert versions.verdict("14.1-12.30", netscaler) == "fixed"
    # A marketing year never compares with a build number.
    assert versions.verdict("13.0.6", [{"from": "2021.0", "before": "2021.0.7"}]) == "unknown"
    assert versions.verdict("1.2.3", []) == "unknown"


def test_one_product_has_many_names():
    asa = get_products().get("cisco-asa")
    for vendor, product in (
        ("Cisco", "Adaptive Security Appliance (ASA)"),
        ("Cisco", "Secure Firewall ASA Software and Cisco Secure FTD Software"),
        ("cisco", "adaptive_security_appliance_software"),
    ):
        assert get_products().for_kev(vendor, product) == [asa]
    assert identify("Progress", "MOVEit Transfer").id == "moveit"
    assert identify("Fortra", "Cobalt Strike") is None
    assert identify("", "") is None
    assert named_in("FortiOS and FortiProxy")[0].maker == "Fortinet"


def test_catalogue_covers_real_problems_with_a_fix_to_follow():
    for product in get_products().all():
        assert all(get_knowledge_base().get(fp) for fp in product.fingerprints), product.id
        assert identify("", product.names[0]) == product, product.id
        assert product.label.count(product.maker) == 1, product.id


@pytest.mark.parametrize(
    ("headers", "title", "body", "product", "version"),
    [
        ({}, "", "Ollama is running", "ollama", ""),
        ({"x-jenkins": "2.426.1"}, "", "", "jenkins", "2.426.1"),
        ({"server": "Cleo Harmony/5.8.0.21 (Linux)"}, "", "", "cleo", "5.8.0.21"),
        ({"server": "ScreenConnect/23.9.7.8804-1"}, "", "", "screenconnect", "23.9.7.8804"),
        (
            {},
            "",
            '{"title":"qdrant - vector search engine","version":"1.9.0"}',
            "qdrant",
            "1.9.0",
        ),
    ],
)
def test_signs_recognise_products(headers, title, body, product, version):
    sign, found = signs.recognise(headers, title, body)
    assert (sign.product.id, found) == (product, version)


def test_an_ordinary_page_is_no_product():
    assert signs.recognise({"server": "nginx"}, "Welcome", "<h1>Hello</h1>") is None


def test_signs_only_ask_for_plain_paths():
    for sign in signs.get_signs():
        assert sign.problem in {p for fp in get_knowledge_base().all() for p in fp.protocols}
        for ask in sign.ask:
            # Never a path that runs a model, a tool or a flow.
            assert not any(
                word in ask.path
                for word in ("generate", "chat", "completions", "pull", "call", "run", "invoke")
            )
    with pytest.raises(SchemaError):
        signs.parse({"signs": [{"product": "ollama", "problem": "ai-model-server"}]})


RECORD = {
    "containers": {
        "cna": {
            "affected": [
                {
                    "vendor": "Cisco",
                    "product": "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software",
                    "versions": [
                        {"status": "affected", "version": v}
                        for v in ("9.8.1", "9.8.4.48", "9.8.2", "9.12.1")
                    ],
                },
                {"vendor": "n/a", "product": "n/a", "versions": [{"version": "n/a"}]},
            ]
        },
        "adp": [
            {
                "title": "CISA ADP Vulnrichment",
                "affected": [
                    {
                        "vendor": "paloaltonetworks",
                        "product": "pan-os",
                        "versions": [
                            {
                                "status": "affected",
                                "version": "10.2.0",
                                "lessThan": "10.2.9-h1",
                                "changes": [{"at": "10.2.8-h3", "status": "unaffected"}],
                            }
                        ],
                    }
                ],
                "metrics": [
                    {
                        "other": {
                            "type": "ssvc",
                            "content": {
                                "options": [
                                    {"Exploitation": "active"},
                                    {"Automatable": "yes"},
                                    {"Technical Impact": "total"},
                                ]
                            },
                        }
                    }
                ],
            }
        ],
    }
}


def test_records_are_reduced_to_the_facts_we_use():
    facts = context.extract(RECORD)
    assert (facts["exploitation"], facts["automatable"], facts["total_impact"]) == (
        "active",
        True,
        True,
    )
    assert facts["affected"]["cisco-asa"] == [
        {"from": "9.8.1", "upto": "9.8.4.48"},
        {"from": "9.12.1"},
    ]
    assert facts["affected"]["pan-os"] == [
        {"fix": "10.2.8-h3"},
        {"from": "10.2.0", "before": "10.2.9-h1"},
    ]
    assert context.extract({})["affected"] == {}


def test_record_addresses(settings):
    settings.CVE_RECORDS_URL = "https://records.example/develop/"
    assert context.record_url("CVE-2025-20333").endswith("/2025/20xxx/CVE-2025-20333.json")
    assert context.record_url("CVE-2021-4034").endswith("/2021/4xxx/CVE-2021-4034.json")


def test_shipped_records_are_well_formed():
    data = json.loads(context.SNAPSHOT.read_text(encoding="utf-8"))
    assert len(data["records"]) > 300
    for cve, facts in data["records"].items():
        assert cve.startswith("CVE-")
        assert set(facts["affected"]) <= {p.id for p in get_products().all()}


def _kev(*items):
    return {
        "vulnerabilities": [
            {"cveID": cve, "vendorProject": v, "product": p, "dateAdded": "2026-01-01"}
            for cve, v, p in items
        ]
    }


@pytest.mark.django_db
def test_kev_sync_keeps_history_and_says_what_is_new():
    one = ("CVE-2024-21762", "Fortinet", "FortiOS")
    first = sync_kev(fetch=lambda url: _kev(one))
    assert first.new_cves == []  # the first copy is not news
    seen = KevEntry.objects.get().first_seen_at
    feed = _kev(one, ("CVE-2024-55956", "Cleo", "Multiple Products"))
    feed["vulnerabilities"][1] |= {"forensicTriage": "Yes", "cwes": ["CWE-276"]}
    second = sync_kev(fetch=lambda url: feed)
    assert second.new_cves == ["CVE-2024-55956"]
    assert KevEntry.objects.get(cve_id="CVE-2024-21762").first_seen_at == seen
    assert KevEntry.objects.get(cve_id="CVE-2024-55956").forensic_triage
    assert set(KevProduct.objects.values_list("product_id", flat=True)) == {"fortios", "cleo"}
    assert "CVE-2024-55956" in referenced_cves()


@pytest.mark.django_db
def test_a_feed_that_lost_most_entries_is_refused():
    sync_kev(fetch=lambda url: _kev(*((f"CVE-2024-{1000 + n}", "A", "B") for n in range(10))))
    run = sync_kev(fetch=lambda url: _kev(("CVE-2024-1000", "A", "B")))
    assert not run.ok
    assert KevEntry.objects.count() == 10


@pytest.mark.django_db
def test_records_are_asked_for_the_whole_catalogue_not_for_what_is_installed(monkeypatch):
    monkeypatch.setattr(context, "load_snapshot", lambda: 0)
    feed = _kev(
        ("CVE-2024-21762", "Fortinet", "FortiOS"),
        ("CVE-2024-3400", "Palo Alto Networks", "PAN-OS"),
        ("CVE-2020-0001", "Unheard", "Of"),
        ("CVE-2020-0002", "Somebody", "Multiple Products"),
    )
    sync_kev(fetch=lambda url: feed)
    asked = []

    def fetch(cve):
        asked.append(cve)
        return RECORD if cve == "CVE-2020-0002" else None

    run = context.sync_context(fetch=fetch, pause=0)
    assert run.ok
    # No organization, no service, and still everything is asked for: nothing leaks.
    assert sorted(asked) == ["CVE-2020-0002", "CVE-2024-21762", "CVE-2024-3400"]
    link_products()
    assert KevProduct.objects.filter(product_id="cisco-asa").exists()
    assert context.wanted() == []
    CveContext.objects.filter(cve_id="CVE-2024-3400").update(
        fetched_at=timezone.now() - timedelta(days=3)
    )
    assert context.wanted() == ["CVE-2024-3400"]


@pytest.mark.django_db
def test_a_failed_download_is_recorded(monkeypatch):
    monkeypatch.setattr(context, "load_snapshot", lambda: 0)
    sync_kev(fetch=lambda url: _kev(("CVE-2024-21762", "Fortinet", "FortiOS")))

    def fetch(cve):
        raise ValueError("bad answer")

    assert not context.sync_context(fetch=fetch, pause=0).ok
    assert SyncRun.objects.filter(source="context", ok=False).exists()


@pytest.mark.django_db
def test_the_shipped_copy_loads_once():
    assert context.load_snapshot() > 300
    assert context.load_snapshot() == 0
