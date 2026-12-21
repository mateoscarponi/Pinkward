"""Azure and Google Cloud from uploaded lists: what is open, what is not known, whose it is."""

import json

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from cloud import analysis, files, services
from cloud.models import CloudAccount
from cloud.providers import azure, google
from cloud.providers.files import EVERY_PORT, open_rules, ports_of
from inventory.models import Asset
from orgs.models import Membership
from remediation import lifecycle
from remediation.models import Finding
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
SUBSCRIPTION = "11111111-2222-3333-4444-555555555555"
BASE = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/shop/providers/Microsoft.Network"
PROJECT = "example-shop"
COMPUTE = f"https://www.googleapis.com/compute/v1/projects/{PROJECT}"
WEB, SPARE = "203.0.113.10", "203.0.113.20"


@pytest.fixture
def org(make_org):
    return make_org()


def declared(org, provider="azure", account_id=None, **options):
    account_id = account_id or (SUBSCRIPTION if provider == "azure" else PROJECT)
    options = {"label": "", "is_ours": True, "user": None, **options}
    return files.declare(org, provider=provider, account_id=account_id, **options)


def upload(account, **lists):
    data = {key: json.dumps(value).encode() for key, value in lists.items()}
    return files.read_lists(account, data, user=None)


# --- Azure ------------------------------------------------------------------------------------


def rule(port="22", access="Allow", priority=100, source="*", **changes):
    return {
        "direction": "Inbound",
        "access": access,
        "priority": priority,
        "protocol": "Tcp",
        "sourceAddressPrefix": source,
        "sourcePortRange": "*",
        "destinationAddressPrefix": "*",
        "destinationPortRange": port,
        **changes,
    }


def firewall(name, *rules, subnet=False):
    item = {"id": f"{BASE}/networkSecurityGroups/{name}", "location": "westeurope"}
    item["securityRules"] = list(rules)
    if subnet:
        item["subnets"] = [{"id": f"{BASE}/virtualNetworks/v/subnets/a"}]
    return item


def azure_lists(*firewalls, own="web-nsg", sku="Standard"):
    card = {
        "id": f"{BASE}/networkInterfaces/web-card",
        "location": "westeurope",
        "virtualMachine": {"id": f"{BASE}/virtualMachines/web"},
        "ipConfigurations": [
            {
                "privateIPAddress": "10.0.0.4",
                # Azure does not care about capital letters in its ids.
                "publicIPAddress": {"id": f"{BASE}/publicIPAddresses/WEB-IP"},
                "subnet": {"id": f"{BASE}/virtualNetworks/v/subnets/a"},
            }
        ],
    }
    if own:
        card["networkSecurityGroup"] = {"id": f"{BASE}/networkSecurityGroups/{own}"}
    web = {"id": f"{BASE}/publicIPAddresses/web-ip", "ipAddress": WEB, "location": "westeurope"}
    balancer = f"{BASE}/loadBalancers/front/frontendIPConfigurations/a"
    spare = {
        "id": f"{BASE}/publicIPAddresses/front-ip",
        "ipAddress": SPARE,
        "location": "westeurope",
        "ipConfiguration": {"id": balancer},
    }
    return {
        "addresses": [{**web, "sku": {"name": sku}}, spare],
        "cards": [card],
        "firewalls": list(firewalls),
    }


def azure_ports(lists):
    snapshot, _ = azure.read(SUBSCRIPTION, lists)
    found = analysis.machine_exposures(snapshot)
    return [label for exposure in found for label in exposure.details["ports"]]


@pytest.mark.parametrize(
    ("rules", "is_open"),
    [
        ([rule()], True),
        ([rule(source="Internet")], True),
        ([rule(source="198.51.100.0/24")], False),
        ([rule(direction="Outbound")], False),
        ([rule(priority=200), rule(access="Deny", priority=100)], False),
        ([rule(priority=100), rule(access="Deny", priority=200)], True),
        # A block for some addresses does not stop the rest.
        ([rule(priority=200), rule(access="Deny", source="198.51.100.0/24")], True),
        ([rule(destinationAddressPrefix="10.0.0.9")], False),
        ([rule(destinationAddressPrefix="10.0.0.0/24")], True),
        ([rule(destinationAddressPrefix="VirtualNetwork")], True),
        # In doubt, a block closes nothing.
        (
            [
                rule(priority=200),
                rule(access="Deny", destinationAddressPrefix="VirtualNetwork"),
            ],
            True,
        ),
        ([rule("", destinationPortRanges=["20-30"])], True),
        ([rule(protocol="Icmp")], False),
        ([{"properties": rule()}], True),
    ],
)
def test_azure_rules_are_read_in_order(rules, is_open):
    assert bool(azure_ports(azure_lists(firewall("web-nsg", *rules)))) is is_open


def test_two_azure_firewalls_must_both_let_it_through():
    both = [
        firewall("web-nsg", rule("*")),
        firewall("subnet-nsg", rule("3389"), subnet=True),
    ]
    snapshot, _ = azure.read(SUBSCRIPTION, azure_lists(*both))
    (exposure,) = analysis.machine_exposures(snapshot)
    assert "web-nsg and subnet-nsg" in exposure.text
    assert len(exposure.details["ports"]) == 1
    assert "port 3389" in exposure.fix
    closed = [both[0], firewall("subnet-nsg", subnet=True)]
    assert azure_ports(azure_lists(*closed)) == []


def test_what_azure_does_not_say_is_not_known(org):
    account = declared(org)
    cases = [
        azure_lists(firewall("another")),  # its firewall is not in the list
        azure_lists(own="", sku="Basic"),  # open without a firewall, and retired
        azure_lists(firewall("web-nsg", rule("many"))),
    ]
    for lists in cases:
        snapshot, _ = azure.read(SUBSCRIPTION, lists)
        states = {row.ip: row.state for row in files.public_addresses(account, snapshot)}
        assert states == {WEB: "unknown", SPARE: "unknown"}
        assert not snapshot.read("ec2", "westeurope")
    snapshot, _ = azure.read(SUBSCRIPTION, azure_lists(own=""))
    assert files.public_addresses(account, snapshot)[0].state == "closed"
    assert snapshot.read("ec2", "westeurope")


def test_azure_storage_that_allows_public_containers_is_not_known():
    name = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/a/providers/Microsoft.Storage/x/shop"
    for fields, known in (
        ({"allowBlobPublicAccess": True}, False),
        ({}, False),
        ({"allowBlobPublicAccess": False}, True),
        ({"publicNetworkAccess": "Disabled"}, True),
    ):
        snapshot, _ = azure.read(SUBSCRIPTION, {"storage": [{"id": name, **fields}]})
        assert snapshot.storage[0].complete is known
        assert not analysis.storage_exposures(snapshot)
        assert snapshot.storage_id(snapshot.storage[0]) == "https://shop.blob.core.windows.net"


# --- Google Cloud -----------------------------------------------------------------------------


def google_rule(name="allow-ssh", ports=("22",), **changes):
    return {
        "name": name,
        "selfLink": f"{COMPUTE}/global/firewalls/{name}",
        "network": f"{COMPUTE}/global/networks/default",
        "direction": "INGRESS",
        "priority": 1000,
        "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": "tcp", "ports": list(ports)}],
        **changes,
    }


def machine(status="RUNNING", tags=("web",), network=None, **changes):
    return {
        "id": "1234",
        "name": "shop",
        "zone": f"{COMPUTE}/zones/europe-west1-b",
        "status": status,
        "tags": {"items": list(tags)},
        "serviceAccounts": [{"email": "shop@example.test"}],
        "networkInterfaces": [
            {
                "network": network or f"{COMPUTE}/global/networks/default",
                "accessConfigs": [{"natIP": WEB}],
            }
        ],
        **changes,
    }


DENY = {"allowed": None, "denied": [{"IPProtocol": "all"}], "name": "deny"}


@pytest.mark.parametrize(
    ("rules", "is_open"),
    [
        ([google_rule()], True),
        ([google_rule(disabled=True)], False),
        ([google_rule(direction="EGRESS")], False),
        ([google_rule(sourceRanges=["198.51.100.0/24"])], False),
        ([google_rule(sourceRanges=[], sourceTags=["web"])], False),
        ([google_rule(sourceRanges=None)], True),
        ([google_rule(targetTags=["web"])], True),
        ([google_rule(targetTags=["db"])], False),
        ([google_rule(targetServiceAccounts=["shop@example.test"])], True),
        ([google_rule(network=f"{COMPUTE}/global/networks/other")], False),
        ([google_rule(), google_rule(**DENY)], False),  # at the same number a block wins
        ([google_rule(priority=0), google_rule(**DENY)], True),
        ([google_rule(), google_rule(**{**DENY, "priority": 1, "targetTags": ["db"]})], True),
        ([google_rule(allowed=[{"IPProtocol": "6"}])], True),
        ([google_rule(allowed=[{"IPProtocol": "icmp"}])], False),
    ],
)
def test_google_rules_are_read_in_order(rules, is_open):
    snapshot, refused = google.read(PROJECT, {"machines": [machine()], "firewalls": rules})
    assert refused == 0
    found = analysis.machine_exposures(snapshot)
    assert bool(found) is is_open
    if is_open:
        assert "Change firewall rule allow-ssh" in found[0].fix
        assert found[0].region == "europe-west1"


def test_a_google_machine_that_is_off_or_in_a_shared_network(org):
    account = declared(org, "gcp")
    off, _ = google.read(PROJECT, {"machines": [machine("TERMINATED")], "firewalls": []})
    assert files.public_addresses(account, off)[0].state == "off"
    network = "https://www.googleapis.com/compute/v1/projects/another/global/networks/n"
    shared, _ = google.read(PROJECT, {"machines": [machine(network=network)], "firewalls": []})
    assert files.public_addresses(account, shared)[0].state == "unknown"
    assert not shared.read("ec2", "europe-west1")


def bucket(name, prevention="inherited", uniform=True):
    access = {
        "publicAccessPrevention": prevention,
        "uniformBucketLevelAccess": {"enabled": uniform},
    }
    return {"name": name, "location": "EU", "iamConfiguration": access}


def grant(name, role="roles/storage.objectViewer", member="allUsers"):
    bindings = [{"role": role, "members": [member, "user:somebody@example.com"]}]
    return {"resource": f"//storage.googleapis.com/{name}", "policy": {"bindings": bindings}}


def test_google_buckets(org):
    account = declared(org, "gcp")
    buckets = [
        bucket("read"),
        bucket("write"),
        bucket("stopped", prevention="enforced"),
        bucket("private"),
        bucket("each-file", uniform=False),
    ]
    public = [
        grant("read"),
        grant("write", "roles/storage.objectAdmin", "allAuthenticatedUsers"),
        grant("stopped"),
    ]
    check, _ = upload(account, buckets=buckets, public=public)
    found = {f.asset.identifier: f for f in Finding.objects.all()}
    assert set(found) == {"gs://read", "gs://write"}
    assert found["gs://write"].change["signals"] == {"writable": True}
    assert "Anyone with a Google account" in found["gs://write"].change["text"]
    assert "public access prevention" in found["gs://read"].change["fix"]
    assert "somebody@example.com" not in json.dumps(check.snapshot)
    assert check.counts["unknown_buckets"] == 1
    # Without the list of permissions nothing is said about a bucket, and nothing closes.
    snapshot, _ = google.read(PROJECT, {"buckets": buckets})
    assert [b.name for b in snapshot.storage if b.complete] == ["stopped"]
    upload(account, buckets=buckets)
    assert Finding.objects.filter(status="open").count() == 2
    upload(account, buckets=buckets, public=[])
    assert not Finding.objects.filter(status="open").exists()


# --- Accounts, findings and pages -------------------------------------------------------------


def test_a_door_opens_a_finding_and_a_newer_list_closes_it_without_proof(org):
    account = declared(org)
    opened = azure_lists(firewall("web-nsg", rule()))
    for _ in range(2):
        _check, refused = upload(account, **opened)
        assert refused == 0
    finding = Finding.objects.get()
    assert (finding.asset.identifier, finding.asset.discovered_via) == (WEB, "azure")
    assert "Azure subscription" in finding.change["source"]
    assert "does not say if it is on" in finding.change["text"]
    lifecycle.schedule_retest(finding, now=finding.first_seen)
    assert finding.retest_due_at is None
    # A missing list, or one of another subscription, never closes anything.
    upload(account, addresses=opened["addresses"], cards=[])
    text = json.dumps(opened).replace(SUBSCRIPTION, "99999999-2222-3333-4444-555555555555")
    _, refused = upload(account, **json.loads(text))
    assert refused == 4
    finding.refresh_from_db()
    assert finding.status == "open"
    upload(account, **azure_lists(firewall("web-nsg")))
    finding.refresh_from_db()
    assert finding.status == "resolved"
    assert finding.verified_fixed_at is None


def test_addresses_nobody_listed_come_first(org):
    verified_scope(org, "203.0.113.16/28")
    account = declared(org)
    check, _ = upload(account, **azure_lists(firewall("web-nsg", rule())))
    snapshot = services.Snapshot.from_dict(check.snapshot)
    rows = files.public_addresses(account, snapshot)
    assert [(row.ip, row.listed, row.state) for row in rows] == [
        (WEB, False, "open"),
        (SPARE, True, "unknown"),
    ]
    assert rows[1].holder == "loadbalancers front"
    assert Asset.objects.filter(cloud_account=account).count() == 2


def test_only_an_administrator_declares_and_it_is_not_checked_every_day(client, member):
    from core.models import AuditEvent

    user, org, membership = member(role=Membership.Role.ANALYST)
    client.force_login(user)
    url = reverse("cloud:declare", args=[org.slug])
    data = {"provider": "gcp", "account_id": PROJECT, "is_ours": "on"}
    assert client.post(url, data).status_code == 403
    membership.role = Membership.Role.ADMIN
    membership.save()
    client.post(url, {**data, "is_ours": ""})
    client.post(url, {**data, "account_id": 'x"; rm'})
    client.post(url, {**data, "provider": "aws"})
    assert not CloudAccount.objects.exists()
    client.post(url, data)
    account = CloudAccount.objects.get()
    assert account.access == "file"
    assert AuditEvent.objects.filter(action="cloud.account_declared").exists()
    assert account not in services.due_accounts()
    for name in ("check", "test", "update"):
        assert client.post(reverse(f"cloud:{name}", args=[org.slug, account.pk])).status_code == 404


def test_the_page_before_and_after_the_lists(client, member, make_org):
    user, org, _ = member(role=Membership.Role.ANALYST)
    account = declared(org)
    client.force_login(user)
    url = reverse("cloud:account", args=[org.slug, account.pk])
    page = client.get(url).content.decode()
    assert "<b>not known</b>" in page
    assert f"az network nsg list --subscription {SUBSCRIPTION}" in page
    lists = azure_lists(firewall("<script>", rule()), own="<script>")
    lists["firewalls"].append(firewall("unused", rule("3389")))
    sent = {
        # As Windows PowerShell writes it.
        key: SimpleUploadedFile("a.json", json.dumps(value).encode("utf-16"))
        for key, value in lists.items()
    }
    client.post(reverse("cloud:upload", args=[org.slug, account.pk]), sent)
    page = client.get(url).content.decode()
    assert WEB in page
    assert "<script>" not in page.replace("<script src", "").replace("<script defer", "")
    assert "Firewalls that nothing uses yet" in page
    assert client.get(reverse("cloud:overview", args=[org.slug])).status_code == 200
    other = declared(make_org())
    theirs = reverse("cloud:upload", args=[org.slug, other.pk])
    assert client.post(theirs, {}).status_code == 404


@pytest.mark.parametrize(
    "data", [b"", b"no", b"{}", b"[1]", b"[" * 100_000, b" " * (10 << 20) + b"["]
)
def test_other_files_are_refused(org, data):
    account = declared(org)
    with pytest.raises(services.CloudError):
        files.read_lists(account, {"addresses": data}, user=None)
    assert not account.checks.exists()


def test_fields_of_another_kind_break_nothing(org):
    for provider, reader in (("azure", azure), ("gcp", google)):
        account = declared(org, provider)
        good = azure_lists(firewall("web-nsg", rule())) if provider == "azure" else {}
        for value in (None, 7, "x", [], [7], {"a": 1}):
            broken = {}
            for key in reader.LISTS:
                item = (good.get(key) or [{"zone": f"{COMPUTE}/zones/a", "name": "a"}])[0]
                keep = ("id", "zone")
                broken[key] = [{k: v if k in keep else value for k, v in item.items()}]
                broken[key][0].update(
                    dict.fromkeys(("policy", "networkInterfaces", "iamConfiguration"), value)
                )
            upload(account, **broken)


def test_ports_as_sets():
    assert ports_of(["*"]) == EVERY_PORT
    rules = open_rules("g", "g", {(4, "tcp"): ports_of(["22", "80-81"]), (6, "udp"): EVERY_PORT})
    assert [(r.protocol, r.first_port, r.last_port, r.source) for r in rules] == [
        ("tcp", 22, 22, "0.0.0.0/0"),
        ("tcp", 80, 81, "0.0.0.0/0"),
        ("udp", 0, 65535, "::/0"),
    ]
    for wrong in ("x", "70000", "5-1", "-1"):
        with pytest.raises(ValueError, match="unknown port"):
            ports_of([wrong])


def test_prowler_is_read_for_a_declared_account(org):
    from tests.test_scanner_files import load, prowler

    declared(org)
    cloud = {"provider": "azure", "account": {"uid": SUBSCRIPTION.upper()}}
    batch = load(org, "prowler", json.dumps([prowler(cloud=cloud)]))
    assert batch.findings_opened == 1
    assert Finding.objects.get().asset.identifier == f"azure:{SUBSCRIPTION}"


def test_a_small_file_cannot_ask_for_endless_work(org, monkeypatch):
    many = rule(port=None, destinationPortRanges=[str(port) for port in range(1, 3001, 2)])
    lists = azure_lists(firewall("web-nsg", many))
    account = declared(org)
    upload(account, **lists)
    monkeypatch.setattr("cloud.providers.files.MOST_RULES", 1000)
    with pytest.raises(services.CloudError, match="too many"):
        upload(account, **lists)
    monkeypatch.undo()
    monkeypatch.setattr("cloud.providers.files.MOST_WORK", 1000)
    with pytest.raises(services.CloudError, match="too many"):
        upload(account, **lists)
    assert account.checks.count() == 1


def test_uploads_have_an_hourly_limit(client, member, monkeypatch):
    monkeypatch.setattr("cloud.views.UPLOADS_PER_HOUR", 1)
    user, org, _ = member()
    account = declared(org)
    client.force_login(user)
    address = reverse("cloud:upload", args=[org.slug, account.pk])
    assert "Too many uploads" not in client.post(address, follow=True).content.decode()
    page = client.post(address, follow=True).content.decode()
    assert "Too many uploads" in page
