"""The cloud connector (ADR 0014): the AWS reader and the guard it sends through, the exposure
rules, inventory and findings, checks, the pages and the training account. Nothing leaves the
test: AWS answers come from recordings, from moto (an AWS simulator that runs inside the test) or
from fakes."""

from __future__ import annotations

import io
import ipaddress
import json
import re
import urllib.parse
from datetime import timedelta
from pathlib import Path

import pytest
import urllib3
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.exceptions import ReadTimeoutError as AwsReadTimeoutError
from celery.exceptions import SoftTimeLimitExceeded
from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone
from moto import mock_aws

from cloud import analysis, services, tasks, training, views
from cloud.models import CloudAccount, CloudCheck
from cloud.providers import aws, get
from cloud.providers.base import Database, Machine, OpenRule, ProviderError, Snapshot
from core import local_mode, netsafe
from core.models import AuditEvent
from inventory import discovery
from inventory.management.commands.load_training_data import DEFAULT_NAMES
from inventory.models import Asset, visible
from orgs.models import Membership
from remediation import lifecycle
from remediation.models import Finding
from remediation.views import visible_findings

ACCOUNT = training.ACCOUNT_ID
OTHER = "210987654321"
OTHER_ROLE = f"arn:aws:iam::{OTHER}:role/ReadOnly"
KEYS = {
    "aws_access_key_id": "test-key-id",
    "aws_secret_access_key": "test-secret",
    "aws_session_token": None,
}
PLATFORM_IDENTITY = {
    "Account": "111122223333",
    "Arn": "arn:aws:sts::111122223333:assumed-role/PinkwardPlatform/i-0abc",
}
ROLE_IDENTITY = {
    "Account": OTHER,
    "Arn": f"arn:aws:sts::{OTHER}:assumed-role/ReadOnly/pinkward-1",
}
ALL = {"Type": "Group", "URI": aws.ALL_USERS}
AUTHENTICATED = {"Type": "Group", "URI": aws.AUTHENTICATED_USERS}
ENFORCED = {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}
AI = f"AWS account {ACCOUNT}"
INVOICES = "example-saltmarsh-invoices"
WEB = "SSH and Remote Desktop (RDP) on web-1"
GATEWAY = "Modbus/TCP controller on warehouse-gateway"


# --- Helpers -------------------------------------------------------------------------------------


@pytest.fixture
def platform(settings):
    """The platform's own keys, as an operator sets them in the environment."""
    settings.CLOUD_AWS_ACCESS_KEY_ID = "test-key-id"
    settings.CLOUD_AWS_SECRET_ACCESS_KEY = "test-secret"
    settings.CLOUD_AWS_SESSION_TOKEN = ""
    settings.CLOUD_AWS_KEYS_ORGANIZATION = ""
    return settings


@pytest.fixture
def trained(member):
    """A training organization with its recorded AWS account, checked once."""
    user, org, _ = member(name="Saltmarsh Training", is_training=True)
    assert training.record_training_check(org, user)
    return user, org, CloudAccount.objects.get(organization=org)


def client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "test"}}, "Operation")


def grants(*pairs) -> list[dict]:
    return [{"Grantee": grantee, "Permission": permission} for grantee, permission in pairs]


def raising(error):
    def fail(*args, **kwargs):
        raise error

    return fail


def recorded(tmp_path, change=None) -> aws.RecordedCaller:
    """The training recording, changed by ``change(data)``, in a folder of its own."""
    data = json.loads((aws.RECORDINGS / "account.json").read_text(encoding="utf-8"))
    if change is not None:
        change(data)
    folder = tmp_path / f"recording-{len(list(tmp_path.iterdir()))}"
    folder.mkdir()
    (folder / "account.json").write_text(json.dumps(data), encoding="utf-8")
    return aws.RecordedCaller(folder)


def region(data, name="eu-west-1") -> dict:
    return data["regions"][name]


class Failing:
    """A recorded account where chosen calls fail the way AWS, the network or the guard fail."""

    def __init__(self, caller, failures: dict):
        self.caller, self.failures = caller, failures

    def _fail(self, service, region, operation):
        error = self.failures.get((service, region, operation)) or self.failures.get(
            (service, operation)
        )
        if error is not None:
            raise error

    def call(self, service, region, operation, **params):
        self._fail(service, region, operation)
        return self.caller.call(service, region, operation, **params)

    def pages(self, service, region, operation, key, limit, **params):
        self._fail(service, region, operation)
        return self.caller.pages(service, region, operation, key, limit, **params)


class FakeAws:
    """Stands in for AWS's security token service: which roles the platform assumes, with or
    without the external ID, and who the credentials say they are."""

    def __init__(self, monkeypatch, *, probe=None, assume=None, identity=None, platform=None):
        self.assumed: list[tuple] = []
        self.identity_calls = 0
        self.probe = probe  # the call without the external ID: an error, or None to accept it
        self.assume = assume  # the call with it
        self.identity = identity or ROLE_IDENTITY  # a role session's identity, or an error
        self.platform = platform or PLATFORM_IDENTITY  # the platform's own keys
        monkeypatch.setattr(aws, "assume_role", self.assume_role)
        monkeypatch.setattr(aws, "LiveCaller", self.caller)

    def assume_role(self, keys, role_arn, external_id, session_name, *, ai=False):
        self.assumed.append((role_arn, external_id, session_name))
        error = self.probe if external_id is None else self.assume
        if error is not None:
            raise error
        return {
            "aws_access_key_id": "temporary-key-id",
            "aws_secret_access_key": "temporary-secret",
            "aws_session_token": "temporary-token",
        }

    def caller(self, keys):
        fake = self

        class Caller:
            def __init__(self):
                self.keys = keys

            def call(self, service, region, operation, **params):
                if operation != "GetCallerIdentity":
                    return {}
                fake.identity_calls += 1
                temporary = keys.get("aws_session_token") == "temporary-token"
                answer = fake.identity if temporary else fake.platform
                if isinstance(answer, Exception):
                    raise answer
                return answer

            def pages(self, service, region, operation, key, limit, **params):
                return [], 1, False

        return Caller()


def check_again(account, caller, monkeypatch) -> CloudCheck:
    monkeypatch.setattr(services, "caller_for", lambda acc: caller)
    check = services.start_check(account, trigger=CloudCheck.Trigger.MANUAL)
    return services.run_check(check)


def by_subject(org) -> dict[str, Finding]:
    return {f.change["subject"]: f for f in Finding.objects.filter(organization=org)}


def url(name, org, *args) -> str:
    return reverse(f"cloud:{name}", args=[org.slug, *args])


# --- The guard and the endpoints -----------------------------------------------------------------


def test_the_guard_lets_through_aws_endpoints_only_while_the_connector_is_configured(platform):
    platform.CLOUD_AWS_ACCESS_KEY_ID = ""
    assert aws.endpoint_hosts() == frozenset()
    assert not netsafe.api_allows("aws", "ec2.eu-west-1.amazonaws.com")
    platform.CLOUD_AWS_ACCESS_KEY_ID = "test-key-id"
    for host in [
        "ec2.eu-west-1.amazonaws.com",
        "sts.us-east-1.amazonaws.com",
        "elasticloadbalancing.ap-southeast-2.amazonaws.com",
        "rds.sa-east-1.amazonaws.com",
        "s3.eu-west-1.amazonaws.com",
        "example-bucket.s3.eu-west-1.amazonaws.com",
        f"{ACCOUNT}.s3-control.us-east-1.amazonaws.com",
        "s3.amazonaws.com",
        "iam.amazonaws.com",
        "budgets.amazonaws.com",
        "bedrock.eu-west-1.amazonaws.com",
        "example-bucket.s3.amazonaws.com",
        "EC2.EU-WEST-1.AMAZONAWS.COM.",
    ]:
        assert netsafe.api_allows("aws", host), host
    for host in [
        "sts.amazonaws.com",  # the global endpoint: sessions are asked for in a region
        "lambda.eu-west-1.amazonaws.com",
        "ec2.amazonaws.com",
        "a.b.s3.eu-west-1.amazonaws.com",  # one more label only, as in a TLS certificate
        "-bad.s3.eu-west-1.amazonaws.com",
        "ec2.eu-west-1.amazonaws.com.example.com",
        "s3.cn-north-1.amazonaws.com.cn",  # other partitions stay out
        "example.com",
    ]:
        assert not netsafe.api_allows("aws", host), host
    assert not netsafe.api_allows("another-connector", "ec2.eu-west-1.amazonaws.com")
    assert get("aws") is aws


def test_api_requests_reach_only_registered_hosts_and_keep_the_query(monkeypatch, platform):
    sent = []
    monkeypatch.setattr(netsafe, "https_request", lambda *args, **kwargs: sent.append(args))
    with pytest.raises(netsafe.UnsafeDestinationError, match="not an endpoint"):
        netsafe.api_request("aws", "GET", "https://lambda.eu-west-1.amazonaws.com/")
    netsafe.api_request("aws", "GET", "https://example-bucket.s3.eu-west-1.amazonaws.com/?acl")
    assert sent == [("GET", "example-bucket.s3.eu-west-1.amazonaws.com", "/?acl")]


class _Request:
    method = "POST"
    url = "https://sts.us-east-1.amazonaws.com/"
    body = "Action=GetCallerIdentity&Version=2011-06-15"
    headers = {"Authorization": b"AWS4-HMAC-SHA256 Credential=test-key-id/x", "X-Amz-Date": "1"}


def _result(body=b"<ok/>", truncated=False, status=200) -> netsafe.FetchResult:
    return netsafe.FetchResult(
        status=status, body=body, truncated=truncated, address="192.0.2.1", headers={}
    )


def test_botocore_sends_through_the_guard_and_its_errors_become_botocore_errors(monkeypatch):
    seen = {}

    def answer(api, method, url, **kwargs):
        seen.update(api=api, method=method, url=url, **kwargs)
        return _result()

    monkeypatch.setattr(netsafe, "api_request", answer)
    response = aws.GuardedHttp().send(_Request())
    assert (response.status_code, response.content) == (200, b"<ok/>")
    assert seen["api"] == "aws"
    assert seen["body"] == _Request.body.encode()
    assert seen["headers"]["Authorization"].startswith("AWS4-HMAC-SHA256")
    assert (seen["max_bytes"], seen["timeout"]) == (aws.MAX_ANSWER, aws.TIMEOUT)

    def timeout(*args, **kwargs):
        try:
            raise urllib3.exceptions.ReadTimeoutError(None, "/", "timed out")
        except urllib3.exceptions.ReadTimeoutError as exc:
            raise netsafe.FetchError("timed out") from exc

    for fake, error in [
        (raising(netsafe.UnsafeDestinationError("not an endpoint")), aws.Refused),
        (timeout, AwsReadTimeoutError),
        (raising(netsafe.FetchError("refused")), EndpointConnectionError),
        (lambda *args, **kwargs: _result(truncated=True), aws.TooLarge),
    ]:
        monkeypatch.setattr(netsafe, "api_request", fake)
        with pytest.raises(error):
            aws.GuardedHttp().send(_Request())


def test_bodies_are_sent_whole_and_never_streamed():
    assert aws._as_bytes(None) is None
    assert aws._as_bytes(b"") is None
    assert aws._as_bytes("a=1") == b"a=1"
    with pytest.raises(TypeError):
        aws._as_bytes(io.BytesIO(b"x"))


IDENTITY_XML = b"""<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:sts::123456789012:assumed-role/PinkwardReadOnly/pinkward-1</Arn>
    <UserId>EXAMPLEUSERID:pinkward-1</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>c6104cbe-af31-11e0-8154-cbc7ccf896c7</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>"""

ASSUMED_XML = b"""<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>temporary-key-id</AccessKeyId>
      <SecretAccessKey>temporary-secret</SecretAccessKey>
      <SessionToken>temporary-token</SessionToken>
      <Expiration>2026-12-05T10:15:00Z</Expiration>
    </Credentials>
    <AssumedRoleUser>
      <AssumedRoleId>EXAMPLEROLEID:pinkward-1</AssumedRoleId>
      <Arn>arn:aws:sts::210987654321:assumed-role/ReadOnly/pinkward-1</Arn>
    </AssumedRoleUser>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>c6104cbe-af31-11e0-8154-cbc7ccf896c7</RequestId></ResponseMetadata>
</AssumeRoleResponse>"""

DENIED_XML = b"""<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not authorized</Message></Error>
  <RequestId>c6104cbe-af31-11e0-8154-cbc7ccf896c7</RequestId>
</ErrorResponse>"""


def test_live_calls_are_signed_by_botocore_and_sent_only_through_the_guard(monkeypatch, platform):
    sent = []

    def https_request(method, host, path, *, body=None, headers=None, max_bytes, timeout):
        sent.append({"method": method, "host": host, "path": path, "body": body, **headers})
        return _result(IDENTITY_XML)

    monkeypatch.setattr(netsafe, "https_request", https_request)
    answer = aws.LiveCaller(aws.platform_keys()).call("sts", "us-east-1", "GetCallerIdentity")
    assert answer["Account"] == ACCOUNT
    (request,) = sent
    assert (request["method"], request["host"], request["path"]) == (
        "POST",
        "sts.us-east-1.amazonaws.com",
        "/",
    )
    assert request["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=test-key-id/")
    assert b"Action=GetCallerIdentity" in request["body"]
    # Without the connector configured the guard refuses, and nothing is sent or retried.
    platform.CLOUD_AWS_ACCESS_KEY_ID = ""
    with pytest.raises(aws.Refused):
        aws.LiveCaller(KEYS).call("sts", "us-east-1", "GetCallerIdentity")
    assert len(sent) == 1


def test_a_role_session_is_short_and_limited_to_the_reads(monkeypatch, platform):
    sent = []

    def https_request(method, host, path, *, body=None, headers=None, max_bytes, timeout):
        sent.append(urllib.parse.parse_qs(body.decode()))
        return _result(ASSUMED_XML) if len(sent) < 3 else _result(DENIED_XML, status=403)

    monkeypatch.setattr(netsafe, "https_request", https_request)
    keys = aws.assume_role(aws.platform_keys(), OTHER_ROLE, "an-external-id", "pinkward-7")
    assert keys == {
        "aws_access_key_id": "temporary-key-id",
        "aws_secret_access_key": "temporary-secret",
        "aws_session_token": "temporary-token",
    }
    params = sent[0]
    assert params["Action"] == ["AssumeRole"]
    assert params["RoleArn"] == [OTHER_ROLE]
    assert params["DurationSeconds"] == ["900"]
    assert params["ExternalId"] == ["an-external-id"]
    assert params["RoleSessionName"] == ["pinkward-7"]
    assert json.loads(params["Policy"][0]) == aws.read_policy()
    assert len(params["Policy"][0]) <= 2048  # AWS's limit for a session policy (R13.3)
    aws.assume_role(aws.platform_keys(), OTHER_ROLE, None, "pinkward-7")
    assert "ExternalId" not in sent[1]
    with pytest.raises(ClientError) as denied:
        aws.assume_role(aws.platform_keys(), OTHER_ROLE, None, "pinkward-7")
    assert aws.error_code(denied.value) == "AccessDenied"
    assert len(sent) == 3  # a refusal is not retried


def test_the_policies_allow_only_reads_and_trust_only_the_platform_with_the_external_id():
    (statement,) = aws.read_policy()["Statement"]
    assert (statement["Effect"], statement["Resource"]) == ("Allow", "*")
    assert statement["Action"] == aws.READ_ACTIONS
    for action in statement["Action"]:
        _, _, name = action.partition(":")
        assert name.startswith(("Describe", "Get", "List")), action
        assert "*" not in action, action
    assert set(aws.WHAT_IT_READS) == set(aws.READ_ACTIONS)
    (trust,) = aws.trust_policy(aws.TRAINING_PLATFORM, "abc123")["Statement"]
    assert trust["Principal"] == {"AWS": aws.TRAINING_PLATFORM}
    assert trust["Action"] == "sts:AssumeRole"
    assert trust["Condition"] == {"StringEquals": {"sts:ExternalId": "abc123"}}
    assert aws.role_principal(PLATFORM_IDENTITY["Arn"]) == (
        "arn:aws:iam::111122223333:role/PinkwardPlatform"
    )
    assert aws.role_principal(aws.TRAINING_PLATFORM) == aws.TRAINING_PLATFORM


def test_the_configuration_guide_shows_the_minimal_read_policy():
    guide = Path(__file__).resolve().parent.parent / "docs" / "configuration.md"
    readme = guide.read_text(encoding="utf-8")
    section = readme.split("The minimal read policy of the role", 1)[1]
    block = section.split("```json", 1)[1].split("```", 1)[0]
    assert json.loads(block) == aws.read_policy()


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (client_error("AccessDenied"), "AccessDenied"),
        (ClientError({}, "Operation"), "ClientError"),
        (aws.Refused("no"), "RefusedByGuard"),
        (aws.TooLarge("big"), "AnswerTooLarge"),
        (EndpointConnectionError(endpoint_url="https://ec2.eu-west-1.amazonaws.com/"), "Endpoint"),
    ],
)
def test_errors_are_named_by_their_code_only(error, code):
    assert aws.error_code(error).startswith(code)


# --- What a bucket and a firewall rule expose ----------------------------------------------------


def test_a_bucket_policy_is_public_unless_restrict_public_buckets_is_on():
    public = aws.judge_bucket("b", "eu-west-1", set(), policy_public=True, grants=[], ownership={})
    assert public.public
    assert not public.write
    assert public.reasons == ("Its bucket policy lets anyone in.",)
    blocked = aws.judge_bucket(
        "b", "eu-west-1", {"RestrictPublicBuckets"}, policy_public=True, grants=[], ownership={}
    )
    assert not blocked.public
    assert "RestrictPublicBuckets" in blocked.blocked[0]
    assert blocked.guardrails == ("RestrictPublicBuckets",)


def test_public_grants_count_unless_access_control_lists_are_off_or_ignored():
    owner = {"Type": "CanonicalUser", "ID": "owner"}

    def judge(pairs, guardrails=(), ownership=None):
        return aws.judge_bucket(
            "b",
            "eu-west-1",
            set(guardrails),
            policy_public=False,
            grants=grants(*pairs),
            ownership=ownership or {},
        )

    writable = judge([(ALL, "READ"), (ALL, "WRITE"), (owner, "FULL_CONTROL")])
    assert writable.public
    assert writable.write
    assert writable.reasons == (
        "Its access control list lets everyone on the internet list its files and add, replace "
        "and delete its files.",
    )
    readable = judge([(AUTHENTICATED, "READ_ACP"), (AUTHENTICATED, "BOGUS")])
    assert readable.public
    assert not readable.write
    assert readable.reasons == (
        "Its access control list lets anyone with an AWS account read its permissions.",
    )
    assert judge([(ALL, "BOGUS")]).reasons == (
        "Its access control list lets everyone on the internet use it.",
    )
    off = judge([(ALL, "WRITE")], ownership=ENFORCED)
    assert not off.public
    assert not off.write
    assert off.acls_disabled
    assert "turned off (bucket owner enforced)" in off.blocked[0]
    ignored = judge([(ALL, "FULL_CONTROL")], guardrails=("IgnorePublicAcls", "BlockPublicAcls"))
    assert not ignored.public
    assert "IgnorePublicAcls makes S3 ignore it" in ignored.blocked[0]
    assert ignored.guardrails == ("BlockPublicAcls", "IgnorePublicAcls")


def test_open_rules_keep_only_rules_open_to_anyone_and_widen_missing_ports():
    group = {
        "GroupId": "sg-1",
        "GroupName": "mixed",
        "IpPermissions": [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "198.51.100.0/24"}],
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            },
            {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {
                "IpProtocol": "17",
                "FromPort": 161,
                "ToPort": 162,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "icmp",
                "FromPort": -1,
                "ToPort": -1,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "6",
                "FromPort": -1,
                "ToPort": -1,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "203.0.113.0/24"}],
            },
        ],
    }
    rules = aws.open_rules(group)
    assert [(r.protocol, r.first_port, r.last_port, r.source) for r in rules] == [
        ("tcp", 22, 22, "0.0.0.0/0"),
        ("tcp", 22, 22, "::/0"),
        ("all", 0, 65535, "0.0.0.0/0"),
        ("udp", 161, 162, "0.0.0.0/0"),
        ("tcp", 0, 65535, "0.0.0.0/0"),
    ]
    assert [rule.family for rule in rules[:2]] == [4, 6]
    assert (rules[0].group, rules[0].group_name) == ("sg-1", "mixed")


# --- Reading an account --------------------------------------------------------------------------


def test_the_training_recording_reads_completely():
    snapshot = aws.read_account(aws.RecordedCaller(), ACCOUNT, training.REGIONS)
    assert snapshot.identity.endswith("assumed-role/PinkwardReadOnly/pinkward-training")
    assert snapshot.regions == ["eu-west-1", "us-east-1"]
    assert not snapshot.errors
    assert not snapshot.truncated
    for name in snapshot.regions:
        for service in aws.REGIONAL_SERVICES:
            assert snapshot.read(service, name)
    assert snapshot.read("s3", "")
    buckets = {s.name.removeprefix("example-saltmarsh-"): s for s in snapshot.storage}
    assert buckets["backups"].region == "us-east-1"
    assert not buckets["backups"].public
    assert buckets["invoices"].public
    assert buckets["invoices"].write
    assert buckets["website"].public
    assert not buckets["website"].write
    assert not buckets["logs"].public
    assert buckets["logs"].acls_disabled
    assert not buckets["partner-share"].public
    assert buckets["partner-share"].blocked
    assert all(bucket.complete for bucket in snapshot.storage)
    assert [b.kind for b in snapshot.balancers] == ["application", "classic"]
    assert snapshot.balancers[1].ports == (80, 443)
    machines = {m.name: m for m in snapshot.machines}
    assert machines["web-1"].addresses == ("203.0.113.10", "2001:db8:c10d::10")
    assert machines["build-server"].state == "stopped"
    assert {a.ip: a.attached_to for a in snapshot.addresses}["203.0.113.44"] == ""
    assert {d.id: d.public for d in snapshot.databases} == {
        "orders-db": True,
        "reports-db": True,
        "billing-db": False,
    }
    calls = {(c.service, c.region, c.operation): c for c in snapshot.calls}
    assert calls[("s3", "eu-west-1", "GetBucketAcl")].count == 4
    assert calls[("s3", "eu-west-1", "GetBucketAcl")].permission == "s3:GetBucketAcl"
    assert calls[("sts", "us-east-1", "GetCallerIdentity")].permission == ""
    # What a check keeps survives the database's JSON unchanged.
    assert Snapshot.from_dict(json.loads(json.dumps(snapshot.as_dict()))) == snapshot


def test_without_chosen_regions_every_enabled_region_is_read():
    snapshot = aws.read_account(aws.RecordedCaller(), ACCOUNT)
    assert snapshot.regions == ["eu-central-1", "eu-west-1", "us-east-1"]


def test_credentials_of_another_account_read_nothing():
    with pytest.raises(ProviderError, match=f"belong to AWS account {ACCOUNT}, not {OTHER}"):
        aws.read_account(aws.RecordedCaller(), OTHER)


@pytest.mark.parametrize(
    ("code", "message"),
    [
        ("InvalidClientTokenId", "AWS did not accept the credentials (InvalidClientTokenId)."),
        ("AccessDenied", "AWS refused GetCallerIdentity (AccessDenied)."),
        ("Throttling", "AWS could not answer GetCallerIdentity (Throttling)."),
    ],
)
def test_an_identity_that_fails_stops_the_check(tmp_path, code, message):
    caller = recorded(
        tmp_path,
        lambda data: data["global"].update({"sts.GetCallerIdentity": {"Error": {"Code": code}}}),
    )
    with pytest.raises(ProviderError) as stopped:
        aws.read_account(caller, ACCOUNT)
    assert str(stopped.value) == message
    assert aws._fatal_message("ec2", "DescribeRegions", "UnauthorizedOperation") == (
        "AWS refused DescribeRegions (UnauthorizedOperation): allow ec2:DescribeRegions."
    )


def test_without_the_list_of_regions_only_chosen_regions_are_read(tmp_path):
    caller = recorded(
        tmp_path,
        lambda data: data["global"].update(
            {"ec2.DescribeRegions": {"Error": {"Code": "UnauthorizedOperation"}}}
        ),
    )
    snapshot = aws.read_account(caller, ACCOUNT, ["us-east-1", "eu-west-1", "xx-moon-1"])
    assert snapshot.regions == ["eu-west-1", "us-east-1"]
    assert snapshot.read("ec2", "us-east-1")  # the list of regions says nothing of its resources
    assert [call.operation for call in snapshot.errors] == ["DescribeRegions"]
    with pytest.raises(ProviderError, match="allow ec2:DescribeRegions"):
        aws.read_account(caller, ACCOUNT)


def test_a_list_cut_at_the_limit_leaves_its_region_unread(monkeypatch):
    monkeypatch.setattr(aws, "MAX_ITEMS", 3)
    snapshot = aws.read_account(aws.RecordedCaller(), ACCOUNT, training.REGIONS)
    assert snapshot.truncated == ["DescribeSecurityGroups in eu-west-1"]
    assert not snapshot.read("ec2", "eu-west-1")
    assert snapshot.read("ec2", "us-east-1")
    assert snapshot.read("rds", "eu-west-1")


def test_without_the_whole_list_of_buckets_the_account_storage_stays_unread(tmp_path, monkeypatch):
    caller = recorded(
        tmp_path,
        lambda data: data["global"].update({"s3.ListBuckets": {"Error": {"Code": "AccessDenied"}}}),
    )
    snapshot = aws.read_account(caller, ACCOUNT, training.REGIONS)
    assert snapshot.storage == []
    assert not snapshot.read("s3", "")
    monkeypatch.setattr(aws, "MAX_BUCKETS", 2)
    snapshot = aws.read_account(aws.RecordedCaller(), ACCOUNT, training.REGIONS)
    assert len(snapshot.storage) == 2
    assert not snapshot.read("s3", "")
    assert snapshot.truncated == ["ListBuckets in us-east-1"]


def test_without_the_account_settings_no_bucket_is_judged():
    caller = Failing(
        aws.RecordedCaller(), {("s3control", "GetPublicAccessBlock"): client_error("AccessDenied")}
    )
    snapshot = aws.read_account(caller, ACCOUNT, training.REGIONS)
    assert not snapshot.read("s3", "")
    assert snapshot.storage
    assert not any(storage.complete for storage in snapshot.storage)
    assert analysis.storage_exposures(snapshot) == []


def test_buckets_in_unknown_regions_or_without_a_location_stay_unjudged(tmp_path):
    def change(data):
        data["global"]["s3.ListBuckets"]["Buckets"][1]["BucketRegion"] = "xx-moon-1"
        data["buckets"]["example-saltmarsh-backups"]["GetBucketLocation"] = {
            "Error": {"Code": "AccessDenied"}
        }

    snapshot = aws.read_account(recorded(tmp_path, change), ACCOUNT, training.REGIONS)
    buckets = {storage.name: storage for storage in snapshot.storage}
    assert buckets[INVOICES].region == "xx-moon-1"
    assert not buckets[INVOICES].complete
    assert not buckets[INVOICES].public
    assert buckets["example-saltmarsh-backups"].region == ""
    assert not buckets["example-saltmarsh-backups"].complete
    assert snapshot.read("s3", "")  # the list itself is whole: a missing bucket is gone
    assert aws._location({"LocationConstraint": "EU"}) == "eu-west-1"
    assert aws._location({"LocationConstraint": None}) == "us-east-1"
    assert aws._location({"LocationConstraint": "ap-south-1"}) == "ap-south-1"


def test_a_failed_regional_read_is_reported_and_leaves_that_service_unread():
    caller = Failing(
        aws.RecordedCaller(),
        {
            ("ec2", "eu-west-1", "DescribeInstances"): client_error("UnauthorizedOperation"),
            ("rds", "eu-west-1", "DescribeDBInstances"): EndpointConnectionError(
                endpoint_url="https://rds.eu-west-1.amazonaws.com/"
            ),
            ("elb", "us-east-1", "DescribeLoadBalancers"): aws.Refused("no"),
            ("ec2", "us-east-1", "DescribeAddresses"): aws.TooLarge("big"),
        },
    )
    snapshot = aws.read_account(caller, ACCOUNT, training.REGIONS)
    assert {(c.service, c.region, c.operation): c.error for c in snapshot.errors} == {
        ("ec2", "eu-west-1", "DescribeInstances"): "UnauthorizedOperation",
        ("rds", "eu-west-1", "DescribeDBInstances"): "EndpointConnectionError",
        ("elb", "us-east-1", "DescribeLoadBalancers"): "RefusedByGuard",
        ("ec2", "us-east-1", "DescribeAddresses"): "AnswerTooLarge",
    }
    assert not snapshot.read("ec2", "eu-west-1")
    assert not snapshot.read("rds", "eu-west-1")
    assert not snapshot.read("elb", "us-east-1")
    assert not snapshot.read("ec2", "us-east-1")
    assert snapshot.read("elbv2", "eu-west-1")
    assert snapshot.read("s3", "")
    assert snapshot.machines == []
    assert snapshot.databases == []


def _client(service: str, region: str = "eu-west-1"):
    return aws._session().create_client(service, region_name=region, **KEYS)


def test_the_reader_understands_aws_answers():
    """The same reader against moto: real answer shapes, pagination and "nothing set" errors.
    The only public addresses are from a documentation range."""
    with mock_aws():
        ec2 = _client("ec2")
        vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
        subnets = [
            ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.20.{n}.0/24", AvailabilityZone=zone)[
                "Subnet"
            ]["SubnetId"]
            for n, zone in ((1, "eu-west-1a"), (2, "eu-west-1b"))
        ]
        admin = ec2.create_security_group(GroupName="admin", Description="test", VpcId=vpc)
        ec2.authorize_security_group_ingress(
            GroupId=admin["GroupId"],
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        database_group = ec2.create_security_group(GroupName="db", Description="test", VpcId=vpc)
        ec2.authorize_security_group_ingress(
            GroupId=database_group["GroupId"],
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        instance = ec2.run_instances(
            ImageId=image,
            MinCount=1,
            MaxCount=1,
            InstanceType="t3.micro",
            SubnetId=subnets[0],
            SecurityGroupIds=[admin["GroupId"]],
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "admin-host"}]}
            ],
        )["Instances"][0]["InstanceId"]
        allocation = ec2.allocate_address(Domain="vpc", Address="203.0.113.77")["AllocationId"]
        ec2.associate_address(AllocationId=allocation, InstanceId=instance)
        ec2.allocate_address(Domain="vpc", Address="203.0.113.78")

        s3 = _client("s3")
        for name in ("example-open", "example-private"):
            s3.create_bucket(
                Bucket=name, CreateBucketConfiguration={"LocationConstraint": "eu-west-1"}
            )
        owner = s3.get_bucket_acl(Bucket="example-open")["Owner"]
        s3.put_bucket_acl(
            Bucket="example-open",
            AccessControlPolicy={"Owner": owner, "Grants": grants((ALL, "READ"), (ALL, "WRITE"))},
        )
        s3.put_public_access_block(
            Bucket="example-private",
            PublicAccessBlockConfiguration=dict.fromkeys(aws.GUARDRAILS, True),
        )

        _client("rds").create_db_instance(
            DBInstanceIdentifier="orders-db",
            Engine="postgres",
            DBInstanceClass="db.t3.micro",
            AllocatedStorage=20,
            MasterUsername="example",
            MasterUserPassword="example-only-1",
            PubliclyAccessible=True,
            VpcSecurityGroupIds=[database_group["GroupId"]],
        )
        _client("elbv2").create_load_balancer(
            Name="web", Subnets=subnets, SecurityGroups=[admin["GroupId"]], Scheme="internet-facing"
        )
        _client("elb").create_load_balancer(
            LoadBalancerName="legacy",
            Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 8080}],
            AvailabilityZones=["eu-west-1a"],
        )

        snapshot = aws.read_account(aws.LiveCaller(KEYS), ACCOUNT, ["eu-west-1"])

    assert not snapshot.errors, snapshot.errors
    assert snapshot.regions == ["eu-west-1"]
    for service in aws.REGIONAL_SERVICES:
        assert snapshot.read(service, "eu-west-1")
    assert snapshot.read("s3", "")
    buckets = {storage.name: storage for storage in snapshot.storage}
    assert buckets["example-open"].public
    assert buckets["example-open"].write
    assert buckets["example-open"].region == "eu-west-1"
    assert not buckets["example-private"].public
    assert buckets["example-private"].guardrails == aws.GUARDRAILS
    machine = next(m for m in snapshot.machines if m.name == "admin-host")
    assert machine.addresses == ("203.0.113.77",)
    assert (machine.state, machine.groups) == ("running", (admin["GroupId"],))
    assert {address.ip for address in snapshot.addresses} == {"203.0.113.77", "203.0.113.78"}
    assert {(b.name, b.kind) for b in snapshot.balancers} == {
        ("web", "application"),
        ("legacy", "classic"),
    }
    assert next(b for b in snapshot.balancers if b.kind == "classic").ports == (80,)
    (database,) = snapshot.databases
    assert (database.id, database.engine, database.port, database.public) == (
        "orders-db",
        "postgres",
        5432,
        True,
    )
    assert database.groups == (database_group["GroupId"],)
    found = {(e.type, e.identifier) for e in analysis.exposures(snapshot)}
    assert (analysis.FIREWALL, "203.0.113.77") in found
    assert (analysis.STORAGE, "s3://example-open") in found
    assert (analysis.DATABASE, database.host) in found


def _conforms(value, shape, path: str) -> None:
    kind = shape.type_name
    if kind == "structure":
        assert isinstance(value, dict), path
        for key, item in value.items():
            assert key in shape.members, f"{path}.{key} is not part of AWS's answer"
            _conforms(item, shape.members[key], f"{path}.{key}")
    elif kind == "list":
        assert isinstance(value, list), path
        for index, item in enumerate(value):
            _conforms(item, shape.member, f"{path}[{index}]")
    elif kind in ("integer", "long"):
        assert isinstance(value, int), path
        assert not isinstance(value, bool), path
    elif kind == "boolean":
        assert isinstance(value, bool), path
    else:  # strings and timestamps, as JSON keeps them
        assert value is None or isinstance(value, str), path


def _recording() -> dict:
    return json.loads((aws.RECORDINGS / "account.json").read_text(encoding="utf-8"))


def test_the_recordings_have_the_shapes_aws_answers_with():
    data = _recording()
    session = aws._session()
    answers = list(data["global"].items())
    answers += [item for answers in data["regions"].values() for item in answers.items()]
    answers += [
        (f"s3.{operation}", answer)
        for bucket in data["buckets"].values()
        for operation, answer in bucket.items()
    ]
    for name, answer in answers:
        service, operation = name.split(".")
        assert (service, operation) in aws.ACTIONS, name
        if "Error" in answer:
            assert set(answer) == {"Error"}, name
            assert answer["Error"]["Code"], name
            continue
        shape = session.get_service_model(service).operation_model(operation).output_shape
        _conforms(answer, shape, name)


def test_the_recordings_use_documentation_addresses_and_names_only():
    documentation = [
        ipaddress.ip_network(network)
        for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    ]
    private = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12")]

    def walk(value, key=""):
        if isinstance(value, dict):
            for name, item in value.items():
                yield from walk(item, name)
        elif isinstance(value, list):
            for item in value:
                yield from walk(item, key)
        else:
            yield key, value

    seen = 0
    for key, value in walk(_recording()):
        if key in ("PublicIp", "PublicIpAddress", "Ipv6Address", "CidrIp", "CidrIpv6"):
            network = ipaddress.ip_network(value, strict=False)
            allowed = [n for n in documentation + private if n.version == network.version]
            assert network.prefixlen == 0 or any(network.subnet_of(n) for n in allowed), value
            seen += 1
        if key in ("DNSName", "Address") and value:
            assert value.endswith(".example.net"), value
            seen += 1
    assert seen > 20


# --- What a snapshot exposes ---------------------------------------------------------------------


def rule(group, first, last, source="0.0.0.0/0", protocol="tcp") -> OpenRule:
    return OpenRule(group, "", protocol, first, last, source)


def snapshot_with(*, machines=(), databases=(), rules=None, names=None) -> Snapshot:
    return Snapshot(
        provider="aws",
        account=ACCOUNT,
        regions=["eu-west-1"],
        machines=list(machines),
        databases=list(databases),
        rules=rules or {},
        group_names=names or {},
    )


def machine(*addresses, groups=("sg-a",), state="running", name="web") -> Machine:
    return Machine("i-1", name, "eu-west-1", state, addresses, groups)


def test_each_public_address_is_judged_with_the_rules_of_its_own_family():
    snapshot = snapshot_with(
        machines=[
            machine("203.0.113.5", "2001:db8::5", "198.18.0.1", groups=("sg-a", "sg-b")),
            machine("203.0.113.6", state="stopped", name="old"),
        ],
        rules={
            "eu-west-1/sg-a": [rule("sg-a", 22, 22), rule("sg-a", 80, 80)],
            "eu-west-1/sg-b": [rule("sg-b", 3389, 3389, source="::/0")],
        },
        names={"eu-west-1/sg-a": "admin"},
    )
    four, six = analysis.machine_exposures(snapshot)
    assert (four.identifier, four.subject) == ("203.0.113.5", "SSH on web")
    assert four.text == (
        "Instance web (i-1) in eu-west-1 has the public address 203.0.113.5, and security group "
        "sg-a (admin) lets anyone on the internet (0.0.0.0/0) reach SSH on port 22."
    )
    assert four.fix == (
        "In security group sg-a (admin), remove the inbound rules from 0.0.0.0/0 for port 22."
    )
    assert four.signals == {"critical_port": True}
    assert (six.identifier, six.subject) == ("2001:db8::5", "Remote Desktop (RDP) on web")
    assert six.details["source"] == "::/0"
    assert six.details["groups"] == ["sg-b"]
    assert analysis.reportable("not an address") is False


def test_wide_rules_are_summed_up_and_their_fix_names_the_rules():
    snapshot = snapshot_with(
        machines=[machine("203.0.113.5", groups=("sg-a",), name="")],
        rules={
            "eu-west-1/sg-a": [
                rule("sg-a", 0, 65535),
                rule("sg-a", 20, 23),
                rule("sg-a", 3389, 3389),
                rule("sg-a", 0, 65535, protocol="all"),
                rule("sg-a", 47808, 47808, protocol="udp"),  # BACnet
                rule("sg-a", 1700, 1800, protocol="udp"),  # CODESYS
                rule("sg-a", 161, 161, protocol="udp"),  # opens nothing sensitive
            ]
        },
    )
    (exposure,) = analysis.machine_exposures(snapshot)
    assert exposure.subject.endswith(" more on i-1")
    assert exposure.text.count(",") >= analysis.SHOWN_PORTS - 1
    assert exposure.fix.endswith(
        "for ports 3389 and 47808 (UDP), all traffic, every TCP port, ports 20-23 and "
        "ports 1700-1800 (UDP)."
    )
    assert any(label.endswith("(UDP)") for label in exposure.details["ports"])
    assert analysis.reached(rule("sg-a", 80, 80)) == []  # a web port says nothing on its own


def test_a_public_database_is_reachable_only_when_a_rule_opens_its_port():
    snapshot = snapshot_with(
        databases=[
            Database(
                "orders", "eu-west-1", "postgres", "orders.example.net", 5432, True, ("sg-a",)
            ),
            Database("reports", "eu-west-1", "", "reports.example.net", None, True, ("sg-b",)),
            Database("audit", "eu-west-1", "mysql", "audit.example.net", 3306, True, ("sg-c",)),
            Database("billing", "eu-west-1", "mysql", "billing.example.net", 3306, False, ()),
            Database("new", "eu-west-1", "mysql", "", None, True, ()),
        ],
        rules={
            "eu-west-1/sg-a": [rule("sg-a", 5432, 5432)],
            "eu-west-1/sg-b": [rule("sg-b", 0, 65535, protocol="all")],
            "eu-west-1/sg-c": [rule("sg-c", 22, 22), rule("sg-c", 3306, 3306, protocol="udp")],
        },
    )
    orders, reports, audit = analysis.database_exposures(snapshot)
    assert orders.signals == {"reachable": True}
    assert "orders.example.net:5432" in orders.text
    assert "lets anyone" in orders.text
    assert reports.signals == {"reachable": True}
    assert "(unknown engine)" in reports.text
    assert "reports.example.net." in reports.text
    assert audit.signals == {"reachable": False}
    assert "do not open its port to everyone" in audit.text


def test_open_groups_that_nothing_public_uses_are_listed_apart():
    snapshot = snapshot_with(
        machines=[
            machine("203.0.113.5", groups=("sg-used",)),
            machine("203.0.113.6", groups=("sg-stopped",), state="stopped"),
        ],
        databases=[Database("db", "eu-west-1", "mysql", "db.example.net", 3306, True, ("sg-db",))],
        rules={
            "eu-west-1/sg-used": [rule("sg-used", 22, 22)],
            "eu-west-1/sg-stopped": [rule("sg-stopped", 22, 22), rule("sg-stopped", 3389, 3389)],
            "eu-west-1/sg-db": [rule("sg-db", 3306, 3306)],
            "eu-west-1/sg-all": [rule("sg-all", 0, 65535, protocol="all")],
            "eu-west-1/sg-web": [rule("sg-web", 443, 443)],
        },
        names={"eu-west-1/sg-all": "old-test"},
    )
    assert analysis.idle_groups(snapshot) == [
        {
            "region": "eu-west-1",
            "group": "sg-all",
            "name": "old-test",
            "ports": "every port",
            "critical": True,
        },
        {
            "region": "eu-west-1",
            "group": "sg-stopped",
            "name": "",
            "ports": "SSH and Remote Desktop (RDP)",
            "critical": True,
        },
    ]


# --- Connecting and testing ----------------------------------------------------------------------


def test_the_ways_in_depend_on_the_platform(member, platform):
    _, training_org, _ = member(name="Training Org", is_training=True)
    _, org, _ = member(name="Harbour Freight")
    assert services.access_options(training_org) == {
        "role": "",
        "keys": "Training organizations read a recorded account.",
    }
    options = services.access_options(org)
    assert options["role"] == ""
    assert "does not name this organization" in options["keys"]
    platform.CLOUD_AWS_KEYS_ORGANIZATION = org.slug
    assert services.access_options(org) == {"role": "", "keys": ""}
    platform.CLOUD_AWS_SECRET_ACCESS_KEY = ""
    assert services.access_options(org) == {"role": services.SETUP, "keys": services.SETUP}


def _connect(org, user, **change) -> CloudAccount:
    fields = {
        "account_id": OTHER,
        "label": "  Production  ",
        "access": "role",
        "role_arn": "",
        "regions": ["eu-west-1", "eu-west-1"],
    }
    return services.connect(org, **{**fields, **change}, user=user)


def test_connecting_checks_every_field_and_makes_an_external_id(member, platform):
    user, org, _ = member(name="Harbour Freight")
    for change, message in [
        ({"account_id": "12345"}, "12 digits"),
        ({"access": "other"}, "Choose how"),
        ({"access": "keys"}, "does not name this organization"),
        ({"role_arn": f"arn:aws:iam::{OTHER}:user/someone"}, "A role ARN looks like"),
        ({"role_arn": training.ROLE_ARN}, "must be in the account"),
        ({"regions": ["xx-moon-1"]}, "Unknown regions: xx-moon-1."),
    ]:
        with pytest.raises(services.CloudError, match=re.escape(message)):
            _connect(org, user, **change)
    account = _connect(org, user, role_arn=f" {OTHER_ROLE} ")
    assert (account.label, account.regions, account.role_arn) == (
        "Production",
        ["eu-west-1"],
        OTHER_ROLE,
    )
    assert re.fullmatch(r"[0-9a-f]{40}", account.external_id)
    assert account.verified_at is None
    assert account.session_name == f"pinkward-{account.pk}"
    assert AuditEvent.objects.filter(action="cloud.account_connected", organization=org).exists()
    with pytest.raises(services.CloudError, match="already connected"):
        _connect(org, user)
    platform.CLOUD_AWS_KEYS_ORGANIZATION = org.slug
    keys = _connect(org, user, account_id="111122223333", access="keys", role_arn=OTHER_ROLE)
    assert keys.role_arn == ""
    assert str(keys) == "Production"
    platform.CLOUD_AWS_ACCESS_KEY_ID = ""
    with pytest.raises(services.CloudError, match="Off: set CLOUD_AWS_ACCESS_KEY_ID"):
        _connect(org, user, account_id="999988887777")


def test_a_training_organization_reads_only_its_recorded_account(client, trained):
    user, org, account = trained
    with pytest.raises(services.CloudError, match=f"one recorded account: {ACCOUNT}"):
        _connect(org, user)
    client.force_login(user)
    page = client.get(url("overview", org)).content.decode()
    assert "Connect an AWS account" not in page
    assert "reads one recorded account" in page
    assert "What the platform may read" in page
    services.remove(account, user=user)
    assert "Connect an AWS account" in client.get(url("overview", org)).content.decode()
    again = services.verify_connection(_connect(org, user, account_id=ACCOUNT), user=user)
    assert again.verified_at is not None
    assert again.identity.endswith("pinkward-training")


def test_changing_the_role_means_testing_the_connection_again(member, platform):
    user, org, _ = member(name="Harbour Freight")
    account = _connect(org, user, role_arn=OTHER_ROLE)
    account.verified_at, account.identity = timezone.now(), ROLE_IDENTITY["Arn"]
    account.save()
    services.update(account, label="Prod", regions=["us-east-1"], enabled=True, user=user)
    account.refresh_from_db()
    assert account.verified_at is not None
    assert account.regions == ["us-east-1"]
    services.update(
        account, label="Prod", regions=[], enabled=True, role_arn=f"{OTHER_ROLE}2", user=user
    )
    account.refresh_from_db()
    assert account.verified_at is None
    assert account.identity == ""
    assert account.role_arn == f"{OTHER_ROLE}2"
    # Turning an account off works while the platform's keys are gone.
    platform.CLOUD_AWS_ACCESS_KEY_ID = ""
    services.update(account, label="Prod", regions=[], enabled=False, user=user)
    account.refresh_from_db()
    assert not account.enabled
    with pytest.raises(services.CloudError, match="Unknown regions"):
        services.update(account, label="", regions=["xx-moon-1"], enabled=True, user=user)
    assert AuditEvent.objects.filter(action="cloud.account_updated").count() == 3


@pytest.fixture
def role_account(member, platform):
    user, org, _ = member(name="Harbour Freight")
    return user, _connect(org, user, role_arn=OTHER_ROLE)


def test_a_role_passes_the_test_only_when_it_requires_the_external_id(role_account, monkeypatch):
    user, account = role_account
    with pytest.raises(services.CloudError, match="Test the connection first"):
        services.caller_for(account)
    fake = FakeAws(monkeypatch, probe=client_error("AccessDenied"))
    services.verify_connection(account, user=user)
    assert [external for _, external, _ in fake.assumed] == [None, account.external_id]
    assert {name for _, _, name in fake.assumed} == {account.session_name}
    assert account.verified_at is not None
    assert account.identity == ROLE_IDENTITY["Arn"]
    assert account.last_error == ""
    event = AuditEvent.objects.get(action="cloud.connection_tested")
    assert event.details["passed"] is True
    caller = services.caller_for(account)  # a session with the external ID
    assert caller.keys["aws_session_token"] == "temporary-token"
    fake.assume = client_error("AccessDenied")
    with pytest.raises(services.CloudError, match=re.escape("AWS refused to let the platform")):
        services.caller_for(account)


@pytest.mark.parametrize(
    ("probe", "assume", "identity", "message"),
    [
        (None, None, None, "accepts the platform without the external ID"),
        (client_error("InvalidClientTokenId"), None, None, "Could not test the role (Invalid"),
        (aws.Refused("no"), None, None, "Could not test the role (RefusedByGuard)."),
        (
            client_error("AccessDenied"),
            client_error("AccessDenied"),
            None,
            "AWS refused to let the platform assume the role (AccessDenied). Check the role's",
        ),
        (
            client_error("AccessDenied"),
            None,
            {"Account": ACCOUNT, "Arn": "x"},
            f"belong to AWS account {ACCOUNT}, not {OTHER}",
        ),
        (
            client_error("AccessDenied"),
            None,
            client_error("ExpiredToken"),
            "Could not read the identity of the credentials (ExpiredToken).",
        ),
    ],
)
def test_a_failed_test_says_why_and_is_recorded(
    role_account, monkeypatch, probe, assume, identity, message
):
    user, account = role_account
    FakeAws(monkeypatch, probe=probe, assume=assume, identity=identity)
    with pytest.raises(services.CloudError, match=re.escape(message)):
        services.verify_connection(account, user=user)
    account.refresh_from_db()
    assert account.verified_at is None
    assert message in account.last_error
    assert AuditEvent.objects.get(action="cloud.connection_tested").details["passed"] is False


def test_a_role_needs_its_arn_before_anything(member, platform, monkeypatch):
    user, org, _ = member(name="Harbour Freight")
    account = _connect(org, user)
    FakeAws(monkeypatch)
    with pytest.raises(services.CloudError, match="Paste the ARN of the role in the settings"):
        services.verify_connection(account, user=user)
    with pytest.raises(services.CloudError, match="Paste the ARN of the role first"):
        services.caller_for(account)


def test_the_platforms_keys_read_only_the_organization_they_belong_to(
    member, platform, monkeypatch
):
    user, org, _ = member(name="Harbour Freight")
    platform.CLOUD_AWS_KEYS_ORGANIZATION = org.slug
    account = _connect(org, user, access="keys")
    fake = FakeAws(monkeypatch, platform=ROLE_IDENTITY)
    services.verify_connection(account, user=user)
    assert fake.assumed == []
    assert account.verified_at is not None
    assert services.caller_for(account).keys == aws.platform_keys()
    platform.CLOUD_AWS_KEYS_ORGANIZATION = "someone-else"
    for attempt in (services.verify_connection, services.caller_for):
        with pytest.raises(services.CloudError, match="CLOUD_AWS_KEYS_ORGANIZATION names"):
            attempt(account)
    platform.CLOUD_AWS_ACCESS_KEY_ID = ""
    with pytest.raises(services.CloudError, match="Off: set"):
        services.caller_for(account)


def test_the_identity_to_trust_is_read_once_an_hour(member, platform, monkeypatch, caplog):
    _, training_org, _ = member(name="Training Org", is_training=True)
    _, org, _ = member(name="Harbour Freight")
    assert services.platform_principal(training_org) == aws.TRAINING_PLATFORM
    fake = FakeAws(monkeypatch)
    principal = "arn:aws:iam::111122223333:role/PinkwardPlatform"
    assert services.platform_principal(org) == principal
    assert services.platform_principal(org) == principal
    assert fake.identity_calls == 1
    cache.clear()
    fake.platform = client_error("InvalidClientTokenId")
    assert services.platform_principal(org) == ""
    assert "InvalidClientTokenId" in caplog.text
    platform.CLOUD_AWS_ACCESS_KEY_ID = ""
    assert services.platform_principal(org) == ""


# --- Checks, inventory and findings --------------------------------------------------------------


def test_the_training_check_fills_the_inventory_and_opens_prioritised_findings(trained):
    user, org, account = trained
    assert not training.record_training_check(org, user)  # once
    check = services.latest(account)
    assert (check.status, check.trigger) == (CloudCheck.Status.DONE, CloudCheck.Trigger.TRAINING)
    assert check.findings_opened == 7
    assert check.findings_resolved == 0
    counts = check.counts
    assert (counts["buckets"], counts["public_buckets"], counts["unknown_buckets"]) == (5, 2, 0)
    assert (counts["open_addresses"], counts["public_databases"]) == (2, 2)
    assert (counts["idle_groups"], counts["errors"], counts["regions"]) == (1, 0, 2)
    findings = by_subject(org)
    assert set(findings) == {
        INVOICES,
        "example-saltmarsh-website",
        WEB,
        GATEWAY,
        "orders-db",
        "reports-db",
        AI,
    }
    assert findings[INVOICES].priority == Finding.Priority.IMMEDIATE
    assert findings[WEB].priority in (Finding.Priority.IMMEDIATE, Finding.Priority.URGENT)
    assert findings["orders-db"].priority_rank >= findings["reports-db"].priority_rank
    assert findings[WEB].change["fix"].endswith("from 0.0.0.0/0 for ports 22 and 3389.")
    assert findings[INVOICES].steps.count() >= 3
    assets = Asset.objects.filter(organization=org, cloud_account=account)
    assert set(assets.values_list("status", flat=True)) == {Asset.Status.CONFIRMED}
    assert set(assets.values_list("kind", flat=True)) == {
        "cloud_storage",
        "cloud_account",
        "ip",
        "hostname",
    }
    assert set(assets.values_list("discovered_via", flat=True)) == {"aws"}
    assert Asset.objects.filter(visible(), organization=org).count() == assets.count()
    assert visible_findings(org).count() == 7
    gateway = assets.get(identifier="203.0.113.20")
    assert gateway.details["cloud"]["elastic"] is True
    assert discovery.role(gateway) == ("In your AWS account")
    assert assets.get(identifier="203.0.113.44").details["cloud"]["type"] == "elastic-ip"
    assert not assets.filter(identifier="billing-db.c1example.eu-west-1.rds.example.net").exists()


def _fixed(data):
    """Everything the training account exposed, fixed or gone."""
    data["buckets"][INVOICES]["GetBucketAcl"]["Grants"] = data["buckets"][INVOICES]["GetBucketAcl"][
        "Grants"
    ][:1]
    data["global"]["s3.ListBuckets"]["Buckets"] = [
        bucket
        for bucket in data["global"]["s3.ListBuckets"]["Buckets"]
        if bucket["Name"] != "example-saltmarsh-website"
    ]
    eu = region(data)
    for group in eu["ec2.DescribeSecurityGroups"]["SecurityGroups"]:
        if group["GroupName"] == "admin-access":
            group["IpPermissions"] = []
    for reservation in eu["ec2.DescribeInstances"]["Reservations"]:
        for instance in reservation["Instances"]:
            if instance["InstanceId"] == "i-0123456789abcdef1":
                instance["State"] = {"Code": 80, "Name": "stopped"}
    databases = eu["rds.DescribeDBInstances"]["DBInstances"]
    eu["rds.DescribeDBInstances"]["DBInstances"] = [
        database for database in databases if database["DBInstanceIdentifier"] != "reports-db"
    ]
    for database in eu["rds.DescribeDBInstances"]["DBInstances"]:
        database["PubliclyAccessible"] = False
    data["global"]["iam.GetAccountAuthorizationDetails"]["UserDetailList"] = []


def test_a_later_complete_check_closes_what_was_fixed_and_reopens_what_returns(
    trained, tmp_path, monkeypatch
):
    _, org, account = trained
    check = check_again(account, recorded(tmp_path, _fixed), monkeypatch)
    assert (check.status, check.findings_resolved, check.findings_opened) == ("done", 7, 0)
    findings = by_subject(org)
    assert {subject: f.resolution for subject, f in findings.items()} == {
        INVOICES: "The bucket is no longer open to the internet.",
        "example-saltmarsh-website": "The bucket is no longer in the account.",
        WEB: "No security group opens a sensitive port to anyone on this address anymore.",
        GATEWAY: "The address is no longer used by a running instance of the account.",
        "orders-db": "The database no longer has a public address.",
        "reports-db": "The database is no longer in the account.",
        AI: "No long-lived key of the account can run AI models anymore.",
    }
    for finding in findings.values():
        assert finding.status == Finding.Status.RESOLVED
        assert finding.verified_fixed_at
        assert finding.verification == {
            "source": "cloud",
            "at": finding.verification["at"],
            "check": check.pk,
            "account": ACCOUNT,
        }
    # Only the latest check keeps what it read.
    assert account.checks.exclude(snapshot={}).get() == check
    check = check_again(account, aws.RecordedCaller(), monkeypatch)
    assert check.findings_opened == 7
    for finding in by_subject(org).values():
        assert finding.status == Finding.Status.OPEN
        assert finding.reopened_count == 1


def test_an_incomplete_read_closes_nothing(trained, tmp_path, monkeypatch):
    _, org, account = trained
    caller = Failing(
        recorded(tmp_path, _fixed),
        {
            ("ec2", "eu-west-1", "DescribeInstances"): client_error("UnauthorizedOperation"),
            ("rds", "eu-west-1", "DescribeDBInstances"): client_error("AccessDenied"),
            ("s3", "ListBuckets"): client_error("AccessDenied"),
            ("iam", "GetAccountAuthorizationDetails"): client_error("AccessDenied"),
        },
    )
    check = check_again(account, caller, monkeypatch)
    assert check.status == CloudCheck.Status.PARTIAL
    assert check.counts["errors"] == 4
    assert check.findings_resolved == 0
    assert {f.status for f in by_subject(org).values()} == {Finding.Status.OPEN}
    # Regions no longer read keep their findings open too.
    account.regions = ["us-east-1"]
    account.save()
    check = check_again(account, aws.RecordedCaller(), monkeypatch)
    resolved = {s for s, f in by_subject(org).items() if f.status == Finding.Status.RESOLVED}
    assert resolved == set()
    assert check.status == CloudCheck.Status.DONE


def test_a_fix_reported_too_early_and_decoys_stay_as_they_are(trained, monkeypatch):
    _, org, account = trained
    findings = by_subject(org)
    findings[INVOICES].status = Finding.Status.MITIGATED
    findings[INVOICES].save()
    Asset.objects.filter(
        organization=org, identifier=findings["orders-db"].asset.identifier
    ).update(is_decoy=True)
    check_again(account, aws.RecordedCaller(), monkeypatch)
    findings = by_subject(org)
    assert findings[INVOICES].status == Finding.Status.OPEN
    assert findings[INVOICES].status_note == "Reported as fixed, but the cloud check still sees it."
    assert findings["orders-db"].status == Finding.Status.OPEN  # still exposed: never closed


def test_an_asset_found_before_is_confirmed_and_tied_to_the_account(member):
    user, org, _ = member(name="Saltmarsh Training", is_training=True)
    now = timezone.now()
    asset = Asset.objects.create(
        organization=org,
        kind=Asset.Kind.HOSTNAME,
        identifier="web-alb-1234567890.eu-west-1.elb.example.net",
        status=Asset.Status.CANDIDATE,
        discovered_via="dns_cname",
        first_seen=now,
        last_seen=now - timedelta(days=1),
        details={"aliases": ["www.example.net"]},
    )
    training.record_training_check(org, user)
    asset.refresh_from_db()
    assert asset.status == Asset.Status.CONFIRMED
    assert asset.cloud_account is not None
    assert asset.details["aliases"] == ["www.example.net"]
    assert asset.details["cloud"]["type"] == "load-balancer"
    assert discovery.reconcile(org) == 0  # a connected account keeps it confirmed without a scope
    asset.refresh_from_db()
    assert asset.status == Asset.Status.CONFIRMED


def test_removing_an_account_hides_what_it_reported(trained):
    user, org, account = trained
    services.remove(account, user=user)
    assert not CloudAccount.objects.filter(organization=org).exists()
    assert Asset.objects.filter(organization=org).exists()
    assert not Asset.objects.filter(visible(), organization=org).exists()
    assert visible_findings(org).count() == 0
    assert AuditEvent.objects.filter(action="cloud.account_removed", organization=org).exists()


def test_a_check_that_cannot_read_fails_with_a_plain_reason(trained, monkeypatch):
    _, _, account = trained
    for error, message in [
        (ProviderError("AWS refused GetCallerIdentity."), "AWS refused GetCallerIdentity."),
        (SoftTimeLimitExceeded(), "The check took longer than its time limit and was stopped."),
        (KeyError("Reservations"), "The check failed (KeyError)."),
    ]:
        monkeypatch.setattr(aws, "read_account", raising(error))
        check = services.run_check(services.start_check(account, trigger="manual"))
        assert (check.status, check.error) == (CloudCheck.Status.FAILED, message)
        assert check.finished_at is not None
        account.refresh_from_db()
        assert account.last_error == message
    monkeypatch.undo()
    check = services.run_check(services.start_check(account, trigger="manual"))
    account.refresh_from_db()
    assert check.status == CloudCheck.Status.DONE
    assert account.last_error == ""
    assert services.latest(account) == check


def test_one_check_at_a_time_and_a_stuck_one_stops_counting(trained):
    user, _, account = trained
    check = services.start_check(account, trigger="manual", user=user)
    with pytest.raises(services.CloudError, match="already running"):
        services.start_check(account, trigger="manual")
    CloudCheck.objects.filter(pk=check.pk).update(
        started_at=timezone.now() - services.RUN_TIMEOUT - timedelta(minutes=1)
    )
    assert services.start_check(account, trigger="manual")
    assert "Check of Production at " in str(check)


# --- Background jobs, retests and local mode -----------------------------------------------------


def test_a_check_job_runs_only_a_check_that_is_still_running(trained):
    _, _, account = trained
    assert tasks.check_account(999999) == "missing"
    assert tasks.check_account(services.latest(account).pk) == "missing"
    check = services.start_check(account, trigger=CloudCheck.Trigger.MANUAL)
    assert tasks.check_account(check.pk) == CloudCheck.Status.DONE


def test_the_daily_job_checks_the_accounts_that_are_ready(member, platform, monkeypatch):
    _, keys_org, _ = member(name="Keys Org")
    _, org, _ = member(name="Role Org")
    _, training_org, _ = member(name="Training Org", is_training=True)
    platform.CLOUD_AWS_KEYS_ORGANIZATION = keys_org.slug
    now = timezone.now()

    def account(organization, number, **fields):
        return CloudAccount.objects.create(
            organization=organization, account_id=number, external_id=number, **fields
        )

    keys = account(keys_org, "111111111111", access="keys")
    busy = account(org, "222222222222", role_arn=OTHER_ROLE, verified_at=now)
    account(org, "333333333333")  # not tested yet
    account(org, "444444444444", verified_at=now, enabled=False)
    account(training_org, ACCOUNT, verified_at=now)  # training data is checked on request only
    CloudCheck.objects.create(account=busy, organization=org, trigger="manual")
    started = []
    monkeypatch.setattr(tasks.check_account, "delay", started.append)
    assert tasks.check_accounts() == "started 1, already running 1"
    assert CloudCheck.objects.get(pk=started[0]).account == keys


def test_a_due_retest_of_a_cloud_finding_is_a_check_of_its_account(trained):
    _, org, account = trained
    finding = by_subject(org)[INVOICES]
    now = timezone.now()
    lifecycle.schedule_retest(finding, now=now)
    assert finding.retest_note == "The next check of its cloud account checks it again."
    finding.save()
    counts = lifecycle.run_due_retests(now + timedelta(seconds=1))
    assert counts["cloud"] == 1
    assert account.checks.count() == 2
    finding.refresh_from_db()
    assert finding.retest_due_at is None
    assert finding.retest_note == "Checked again by a check of its cloud account."
    # A check already running covers it; an account turned off is not checked.
    for change in (
        lambda: services.start_check(account, trigger="manual"),
        lambda: CloudAccount.objects.filter(pk=account.pk).update(enabled=False),
    ):
        CloudCheck.objects.filter(status=CloudCheck.Status.RUNNING).delete()
        change()
        Finding.objects.filter(pk=finding.pk).update(retest_due_at=now)
        assert lifecycle.run_due_retests(now + timedelta(seconds=1))["cloud"] == 0


def test_local_mode_adds_the_recorded_account_once_and_ends_stuck_checks(make_user, make_org):
    user = make_user()
    org = make_org(
        name=DEFAULT_NAMES["logistics"], slug="saltmarsh-logistics-training", is_training=True
    )
    local_mode._add_cloud(user)
    local_mode._add_cloud(user)
    account = CloudAccount.objects.get(organization=org)
    stuck = services.start_check(account, trigger="manual")
    local_mode._end_interrupted_jobs()
    stuck.refresh_from_db()
    assert stuck.status == CloudCheck.Status.FAILED
    assert stuck.finished_at is not None


# --- Pages ---------------------------------------------------------------------------------------


def test_viewers_see_the_account_and_what_its_check_read(client, trained, member):
    _, org, account = trained
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    client.force_login(viewer)
    overview = client.get(url("overview", org))
    assert overview.status_code == 200
    text = overview.content.decode()
    assert ">Production<" in text
    assert "Connect an AWS account" not in text
    assert "An administrator of" not in text  # an account is connected already
    detail = client.get(url("account", org, account.pk)).content.decode()
    for expected in [
        INVOICES,
        "203.0.113.10",
        "orders-db",
        "old-test",
        "legacy-shop",
        aws.TRAINING_PLATFORM,
        account.external_id,
        "ec2:DescribeSecurityGroups",
        "Every read of the last check",
    ]:
        assert expected in detail, expected
    for action in ("check", "test", "update", "remove"):
        assert client.post(url(action, org, account.pk)).status_code == 403
    assert client.post(url("connect", org)).status_code == 403


def test_analysts_start_checks_within_limits(client, trained, member):
    _, org, account = trained
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    client.force_login(analyst)
    response = client.post(url("check", org, account.pk))
    assert response.status_code == 302
    assert response.url == url("account", org, account.pk)
    assert account.checks.count() == 2
    assert services.latest(account).trigger == "manual"
    for _ in range(views.CHECKS_PER_HOUR - 1):
        client.post(url("check", org, account.pk))
    refused = client.post(url("check", org, account.pk), follow=True).content.decode()
    assert "Too many checks of this account this hour" in refused
    cache.clear()
    services.start_check(account, trigger="manual")
    running = client.post(url("check", org, account.pk), follow=True).content.decode()
    assert "already running" in running
    assert 'http-equiv="refresh"' in client.get(url("overview", org)).content.decode()
    CloudAccount.objects.filter(pk=account.pk).update(enabled=False)
    off = client.post(url("check", org, account.pk), follow=True).content.decode()
    assert "This account is turned off" in off


def test_administrators_connect_test_change_check_and_remove_accounts(
    client, member, platform, monkeypatch
):
    user, org, _ = member(name="Harbour Freight")
    FakeAws(monkeypatch, probe=client_error("AccessDenied"))
    client.force_login(user)
    page = client.get(url("overview", org)).content.decode()
    assert "Connect an AWS account" in page
    assert "No account connected yet." in page
    bad = client.post(url("connect", org), {"account_id": "123", "access": "role"})
    assert bad.status_code == 400
    assert "12 digits" in bad.content.decode()
    response = client.post(
        url("connect", org),
        {"account_id": OTHER, "label": "Production", "access": "role", "regions": ["eu-west-1"]},
    )
    account = CloudAccount.objects.get(organization=org)
    assert response.status_code == 302
    assert response.url == url("account", org, account.pk)
    detail = client.get(response.url).content.decode()
    assert "arn:aws:iam::111122223333:role/PinkwardPlatform" in detail
    assert account.external_id in detail
    failed = client.post(url("test", org, account.pk), follow=True).content.decode()
    assert "The test failed: Paste the ARN of the role in the settings first." in failed
    saved = client.post(
        url("update", org, account.pk),
        {"label": "Production", "role_arn": OTHER_ROLE, "regions": ["eu-west-1"], "enabled": "on"},
        follow=True,
    ).content.decode()
    assert "Saved." in saved
    worked = client.post(url("test", org, account.pk), follow=True).content.decode()
    assert "The connection works." in worked
    client.post(url("check", org, account.pk))
    assert services.latest(account).status == CloudCheck.Status.DONE
    refused = client.post(
        url("update", org, account.pk), {"regions": ["xx-moon-1"]}, follow=True
    ).content.decode()
    assert "Unknown regions" in refused
    cache.clear()
    for _ in range(views.TESTS_PER_HOUR):
        client.post(url("test", org, account.pk))
    limited = client.post(url("test", org, account.pk), follow=True).content.decode()
    assert "Too many tests" in limited
    other, other_org, _ = member(name="Other Org")
    client.force_login(other)
    assert client.get(url("account", other_org, account.pk)).status_code == 404
    client.force_login(user)
    removed = client.post(url("remove", org, account.pk), follow=True)
    assert removed.redirect_chain[-1][0] == url("overview", org)
    assert "was removed" in removed.content.decode()
    assert not CloudAccount.objects.filter(pk=account.pk).exists()


def test_without_the_platforms_keys_the_page_says_the_connector_is_off(client, member, settings):
    settings.CLOUD_AWS_ACCESS_KEY_ID = ""
    user, org, _ = member(name="Harbour Freight")
    client.force_login(user)
    text = client.get(url("overview", org)).content.decode()
    assert "Your operator has not connected the platform to AWS yet" in text
    assert "Connect an AWS account" not in text


def test_cloud_findings_and_assets_link_back_to_their_account(
    client, trained, tmp_path, monkeypatch
):
    user, org, account = trained
    client.force_login(user)
    finding = by_subject(org)[INVOICES]
    detail = reverse("remediation:detail", args=[org.slug, finding.pk])
    page = client.get(detail).content.decode()
    assert url("account", org, account.pk) in page
    assert "What the account shows" in page
    surface = client.get(reverse("inventory:surface", args=[org.slug])).content.decode()
    assert "In your cloud accounts" in surface
    assert f"s3://{INVOICES}" in surface
    check_again(account, recorded(tmp_path, _fixed), monkeypatch)
    page = client.get(detail).content.decode()
    assert f"by a check of AWS account {ACCOUNT}" in page
    assert "The bucket is no longer open to the internet." in page
