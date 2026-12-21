"""Amazon Web Services, read-only (ADR 0014).

botocore (AWS's own library) builds, signs and parses the calls; ``core.netsafe`` sends them, and
only to the AWS endpoints that are registered while the connector is configured. Credentials come
from the environment, or from a role assumed with an external ID and a session policy that allows
only the reads below. AWS's default credential chain (files, profiles, metadata services,
commands) is never used.
"""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import botocore.session
import urllib3
from botocore import xform_name
from botocore.awsrequest import AWSResponse
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, EndpointConnectionError
from botocore.exceptions import ReadTimeoutError as AwsReadTimeoutError
from django.conf import settings

from core import netsafe

from . import aws_ai
from .base import (
    Address,
    Balancer,
    Call,
    Database,
    Machine,
    OpenRule,
    ProviderError,
    Snapshot,
    Storage,
)

NAME = "aws"
API_NAME = "aws"
PARTITION = "aws"  # the commercial partition; China and GovCloud stay out
HOME_REGION = "us-east-1"  # the identity, the regions and the list of buckets
SESSION_SECONDS = 900  # the shortest session AWS gives (R13.3)
MAX_ANSWER = 5 * 1024 * 1024
TIMEOUT = 30.0
MAX_BUCKETS = 1000
MAX_ITEMS = 2000
PAGE_SIZE = 100
RECORDINGS = Path(__file__).resolve().parent.parent / "recordings" / "aws"
# AWS's documentation account: the training organization's platform identity.
TRAINING_PLATFORM = "arn:aws:iam::111122223333:user/pinkward"

# Every call the connector makes, with the IAM action that allows it (ADR 0014, R13.4).
ACTIONS = {
    ("ec2", "DescribeRegions"): "ec2:DescribeRegions",
    ("ec2", "DescribeInstances"): "ec2:DescribeInstances",
    ("ec2", "DescribeSecurityGroups"): "ec2:DescribeSecurityGroups",
    ("ec2", "DescribeAddresses"): "ec2:DescribeAddresses",
    ("elbv2", "DescribeLoadBalancers"): "elasticloadbalancing:DescribeLoadBalancers",
    ("elb", "DescribeLoadBalancers"): "elasticloadbalancing:DescribeLoadBalancers",
    ("rds", "DescribeDBInstances"): "rds:DescribeDBInstances",
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "GetBucketLocation"): "s3:GetBucketLocation",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
    ("s3", "GetBucketPolicyStatus"): "s3:GetBucketPolicyStatus",
    ("s3", "GetBucketAcl"): "s3:GetBucketAcl",
    ("s3", "GetBucketOwnershipControls"): "s3:GetBucketOwnershipControls",
    ("s3control", "GetPublicAccessBlock"): "s3:GetAccountPublicAccessBlock",
    ("sts", "GetCallerIdentity"): "",  # needs no permission (R13.3)
    ("sts", "AssumeRole"): "sts:AssumeRole",
}
READ_ACTIONS = sorted(
    {action for action in ACTIONS.values() if action and action != "sts:AssumeRole"}
)
# Only for the accounts whose administrator asked who can spend on AI models.
AI_ACTIONS = sorted(set(aws_ai.ACTIONS.values()))
ACTIONS |= aws_ai.ACTIONS
# What each permission lets the platform read, in plain words. None reads a file, a database row
# or a secret.
WHAT_IT_READS = {
    "ec2:DescribeAddresses": "The public addresses the account holds (Elastic IPs).",
    "ec2:DescribeInstances": "The machines (EC2 instances), their public addresses and firewalls.",
    "ec2:DescribeRegions": "Which regions the account has turned on.",
    "ec2:DescribeSecurityGroups": "The firewall rules (security groups).",
    "elasticloadbalancing:DescribeLoadBalancers": "Which load balancers face the internet.",
    "rds:DescribeDBInstances": "The databases (RDS), and which have a public address.",
    "s3:GetAccountPublicAccessBlock": "The account-wide Block Public Access settings.",
    "s3:GetBucketAcl": "Who each bucket's access control list (ACL) lets in.",
    "s3:GetBucketLocation": "The region of each bucket.",
    "s3:GetBucketOwnershipControls": "Whether each bucket's access control lists are turned off.",
    "s3:GetBucketPolicyStatus": "Whether each bucket's policy is public (not the policy itself).",
    "s3:GetBucketPublicAccessBlock": "Each bucket's Block Public Access settings.",
    "s3:ListAllMyBuckets": "The names of the buckets.",
}

ACCOUNT_ID = re.compile(r"\d{12}")
ROLE_ARN = re.compile(r"arn:aws:iam::(\d{12}):role/[\w+=,.@/-]{1,576}")
_ASSUMED_ROLE = re.compile(r"arn:aws:sts::(\d{12}):assumed-role/([\w+=,.@-]{1,64})/.+")

# Block Public Access (R13.1); S3 applies the most restrictive combination of account and bucket.
GUARDRAILS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTHENTICATED_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
GRANTEES = {
    ALL_USERS: "everyone on the internet",
    AUTHENTICATED_USERS: "anyone with an AWS account",
}
PERMISSIONS = {
    "READ": "list its files",
    "WRITE": "add, replace and delete its files",
    "READ_ACP": "read its permissions",
    "WRITE_ACP": "change its permissions",
    "FULL_CONTROL": "do anything with it",
}
WRITE_PERMISSIONS = frozenset({"WRITE", "WRITE_ACP", "FULL_CONTROL"})
# Answers that mean "nothing set", not a failure.
NO_SETTING = frozenset(
    {"NoSuchPublicAccessBlockConfiguration", "NoSuchBucketPolicy", "OwnershipControlsNotFoundError"}
)
PROTOCOLS = {"-1": "all", "all": "all", "tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp"}
# The services read in each region; a finding closes only after a complete read of its own.
REGIONAL_SERVICES = ("ec2", "elbv2", "elb", "rds")

# Endpoints the guard lets through while the connector is configured: these services in every
# region of the partition, and one more label where AWS puts a bucket or an account number.
ENDPOINTS = (
    "sts.{region}.amazonaws.com",
    "ec2.{region}.amazonaws.com",
    "elasticloadbalancing.{region}.amazonaws.com",
    "rds.{region}.amazonaws.com",
    "s3.{region}.amazonaws.com",
    "*.s3.{region}.amazonaws.com",
    "*.s3-control.{region}.amazonaws.com",
    *aws_ai.ENDPOINTS,
)
GLOBAL_ENDPOINTS = ("s3.amazonaws.com", "*.s3.amazonaws.com", *aws_ai.GLOBAL_ENDPOINTS)

CONFIG = Config(
    retries={"mode": "standard", "max_attempts": 3},  # waits longer after each throttled try
    ignore_configured_endpoint_urls=True,
)


# --- Configuration ---------------------------------------------------------------------------


def platform_keys() -> dict[str, str | None] | None:
    """The platform's own AWS keys, from the environment only."""
    key = settings.CLOUD_AWS_ACCESS_KEY_ID
    secret = settings.CLOUD_AWS_SECRET_ACCESS_KEY
    if not (key and secret):
        return None
    return {
        "aws_access_key_id": key,
        "aws_secret_access_key": secret,
        "aws_session_token": settings.CLOUD_AWS_SESSION_TOKEN or None,
    }


def configured() -> bool:
    return platform_keys() is not None


def keys_organization() -> str:
    """The one organization (its address name) that may read with the platform's keys directly."""
    return (settings.CLOUD_AWS_KEYS_ORGANIZATION or "").strip()


def _session() -> botocore.session.Session:
    """A botocore session that reads no file, profile or endpoint setting of this computer."""
    session = botocore.session.Session()
    for name, value in (
        ("config_file", os.devnull),
        ("credentials_file", os.devnull),
        ("profile", None),
        ("sts_regional_endpoints", "regional"),
        ("use_fips_endpoint", False),
        ("use_dualstack_endpoint", False),
    ):
        session.set_config_variable(name, value)
    return session


@lru_cache(maxsize=1)
def known_regions() -> tuple[str, ...]:
    """The regions of the commercial partition that this version of botocore knows."""
    return tuple(sorted(_session().get_available_regions("ec2", partition_name=PARTITION)))


@lru_cache(maxsize=1)
def bedrock_regions() -> frozenset[str]:
    return frozenset(_session().get_available_regions("bedrock", partition_name=PARTITION))


@lru_cache(maxsize=1)
def _all_endpoints() -> frozenset[str]:
    hosts = set(GLOBAL_ENDPOINTS)
    for region in known_regions():
        hosts.update(template.format(region=region) for template in ENDPOINTS)
    return frozenset(hosts)


def endpoint_hosts() -> frozenset[str]:
    """What ``netsafe`` may reach for AWS: nothing until the connector is configured."""
    return _all_endpoints() if configured() else frozenset()


def read_policy(*, ai: bool = False) -> dict:
    """The minimal permissions policy: the reads of ADR 0014, section 1, and nothing else. With
    ``ai``, also the reads that tell who can spend on AI models."""
    statements = [
        {
            "Sid": "ExposureReadOnly",
            "Effect": "Allow",
            "Action": READ_ACTIONS,
            "Resource": "*",
        }
    ]
    if ai:
        statements.append(
            {
                "Sid": "AiSpendReadOnly",
                "Effect": "Allow",
                "Action": AI_ACTIONS,
                "Resource": "*",
            }
        )
    return {"Version": "2012-10-17", "Statement": statements}


def trust_policy(principal: str, external_id: str) -> dict:
    """The trust policy of the role: only the platform's identity, only with the external ID."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": principal},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
            }
        ],
    }


def role_principal(arn: str) -> str:
    """The ARN to trust for an identity: a role session answers with its role's ARN."""
    match = _ASSUMED_ROLE.fullmatch(arn)
    return f"arn:aws:iam::{match.group(1)}:role/{match.group(2)}" if match else arn


# --- Sending through the guard ---------------------------------------------------------------


class Refused(Exception):
    """The guard refused the destination. Nothing was sent; botocore does not retry it."""


class TooLarge(Exception):
    """An answer was larger than the connector accepts."""


class _Body:
    def __init__(self, data: bytes):
        self._data = data

    def stream(self, **kwargs):
        yield self._data


def _as_bytes(body) -> bytes | None:
    if body is None or isinstance(body, bytes):
        return body or None
    if isinstance(body, str):
        return body.encode("utf-8") or None
    raise TypeError("the connector sends no streamed bodies")


class GuardedHttp:
    """Replaces botocore's own HTTP client: every request goes through ``netsafe``."""

    def send(self, request) -> AWSResponse:
        headers = {
            name: value.decode("latin-1") if isinstance(value, bytes) else str(value)
            for name, value in request.headers.items()
        }
        try:
            result = netsafe.api_request(
                API_NAME,
                request.method,
                request.url,
                body=_as_bytes(request.body),
                headers=headers,
                max_bytes=MAX_ANSWER,
                timeout=TIMEOUT,
            )
        except netsafe.UnsafeDestinationError as exc:
            raise Refused(str(exc)) from None
        except netsafe.FetchError as exc:
            if isinstance(exc.__cause__, urllib3.exceptions.ReadTimeoutError):
                raise AwsReadTimeoutError(endpoint_url=request.url) from None
            raise EndpointConnectionError(endpoint_url=request.url) from None
        if result.truncated:
            raise TooLarge(f"An answer of AWS was larger than {MAX_ANSWER // (1024 * 1024)} MB.")
        return AWSResponse(request.url, result.status, result.headers, _Body(result.body))


# --- Callers: live, or recorded for training -------------------------------------------------


class LiveCaller:
    """Calls AWS with the given keys. Only ``GuardedHttp`` ever opens a connection."""

    def __init__(self, keys: dict[str, str | None]):
        self._keys = keys
        self._session = _session()
        self._clients: dict[tuple[str, str], Any] = {}

    def client(self, service: str, region: str):
        if (service, region) not in self._clients:
            client = self._session.create_client(
                service, region_name=region, config=CONFIG, **self._keys
            )
            client._endpoint.http_session = GuardedHttp()  # botocore's own client never connects
            self._clients[(service, region)] = client
        return self._clients[(service, region)]

    def call(self, service: str, region: str, operation: str, **params) -> dict:
        return getattr(self.client(service, region), xform_name(operation))(**params)

    def pages(self, service, region, operation, key, limit, **params) -> tuple[list, int, bool]:
        """Up to ``limit`` items under ``key``, the number of requests, and whether more remain."""
        paginator = self.client(service, region).get_paginator(xform_name(operation))
        items: list = []
        requests = 0
        for page in paginator.paginate(**params, PaginationConfig={"PageSize": PAGE_SIZE}):
            requests += 1
            items.extend(page.get(key) or [])
            if len(items) > limit:
                return items[:limit], requests, True
        return items, requests, False


class RecordedCaller:
    """Answers from recordings: the training organization's account (ADR 0014, section 8)."""

    def __init__(self, directory: Path = RECORDINGS):
        self.data = json.loads((directory / "account.json").read_text(encoding="utf-8"))

    def _answer(self, service: str, region: str, operation: str, params: dict) -> dict:
        if "Bucket" in params:
            answer = (self.data["buckets"].get(params["Bucket"]) or {}).get(operation)
        else:
            name = f"{service}.{operation}"
            answer = (self.data["regions"].get(region) or {}).get(name)
            if answer is None:
                answer = self.data["global"].get(name)
        answer = answer or {}
        if "Error" in answer:
            raise ClientError({"Error": answer["Error"]}, operation)
        return answer

    def call(self, service: str, region: str, operation: str, **params) -> dict:
        return self._answer(service, region, operation, params)

    def pages(self, service, region, operation, key, limit, **params) -> tuple[list, int, bool]:
        items = self._answer(service, region, operation, params).get(key) or []
        return items[:limit], 1, len(items) > limit


def assume_role(
    keys: dict, role_arn: str, external_id: str | None, session_name: str, *, ai: bool = False
) -> dict[str, str | None]:
    """Temporary keys for the role, limited to the reads by a session policy (R13.3)."""
    params = {
        "RoleArn": role_arn,
        "RoleSessionName": session_name,
        "DurationSeconds": SESSION_SECONDS,
        "Policy": json.dumps(read_policy(ai=ai), separators=(",", ":")),
    }
    if external_id is not None:
        params["ExternalId"] = external_id
    answer = LiveCaller(keys).call("sts", HOME_REGION, "AssumeRole", **params)
    credentials = answer["Credentials"]
    return {
        "aws_access_key_id": credentials["AccessKeyId"],
        "aws_secret_access_key": credentials["SecretAccessKey"],
        "aws_session_token": credentials["SessionToken"],
    }


def error_code(exc: Exception) -> str:
    """What went wrong, without anything a credential could be in."""
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code") or "ClientError")[:80]
    if isinstance(exc, Refused):
        return "RefusedByGuard"
    if isinstance(exc, TooLarge):
        return "AnswerTooLarge"
    return exc.__class__.__name__[:80]


# --- Reading an account ----------------------------------------------------------------------


class _Reader:
    """Runs the calls of one check and keeps, per call, how many requests and the first error."""

    def __init__(self, caller, snapshot: Snapshot):
        self.caller = caller
        self.snapshot = snapshot
        self._calls: dict[tuple[str, str, str], Call] = {}
        self.failed: set[tuple[str, str]] = set()

    def _note(self, service, region, operation, count=1, error="") -> None:
        key = (service, region, operation)
        previous = self._calls.get(key)
        self._calls[key] = Call(
            service=service,
            region=region,
            operation=operation,
            count=(previous.count if previous else 0) + count,
            error=(previous.error if previous and previous.error else error),
            permission=ACTIONS.get((service, operation), ""),
        )
        if error:
            self.failed.add((service, region))

    def call(self, service, region, operation, *, fatal=False, **params) -> dict | None:
        try:
            answer = self.caller.call(service, region, operation, **params)
        except (ClientError, BotoCoreError, Refused, TooLarge) as exc:
            code = error_code(exc)
            if code in NO_SETTING:
                self._note(service, region, operation)
                return {}
            self._note(service, region, operation, error=code)
            if fatal:
                raise ProviderError(_fatal_message(service, operation, code)) from None
            return None
        self._note(service, region, operation)
        return answer

    def pages(self, service, region, operation, key, limit, **params) -> list | None:
        try:
            items, requests, more = self.caller.pages(
                service, region, operation, key, limit, **params
            )
        except (ClientError, BotoCoreError, Refused, TooLarge) as exc:
            self._note(service, region, operation, error=error_code(exc))
            return None
        self._note(service, region, operation, count=max(requests, 1))
        if more:
            self.snapshot.truncated.append(f"{operation} in {region or 'the account'}")
            self.failed.add((service, region))  # what is beyond the limit is unknown
        return items

    @property
    def calls(self) -> list[Call]:
        return sorted(self._calls.values(), key=lambda c: (c.region, c.service, c.operation))


def _fatal_message(service: str, operation: str, code: str) -> str:
    if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        permission = ACTIONS.get((service, operation), "")
        needed = f": allow {permission}" if permission else ""
        return f"AWS refused {operation} ({code}){needed}."
    if code in ("InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken"):
        return f"AWS did not accept the credentials ({code})."
    return f"AWS could not answer {operation} ({code})."


def read_account(
    caller, account_id: str, wanted: list[str] | None = None, *, ai: bool = False
) -> Snapshot:
    """Everything ADR 0014 reads from one account, normalized."""
    snapshot = Snapshot(provider=NAME, account=account_id)
    reader = _Reader(caller, snapshot)
    try:
        identity = reader.call("sts", HOME_REGION, "GetCallerIdentity", fatal=True) or {}
        if identity.get("Account") != account_id:
            raise ProviderError(
                f"These credentials belong to AWS account {identity.get('Account') or 'unknown'}, "
                f"not {account_id}. Nothing was read."
            )
        snapshot.identity = str(identity.get("Arn", ""))[:300]
        snapshot.regions = _regions(reader, wanted)
        for region in snapshot.regions:
            _read_region(reader, snapshot, region)
        _read_storage(reader, snapshot, account_id)
        if ai:
            snapshot.ai_checked = True
            aws_ai.read(reader, snapshot, account_id, bedrock_regions())
    finally:
        snapshot.calls = reader.calls
    for region in snapshot.regions:
        for service in REGIONAL_SERVICES:
            if (service, region) not in reader.failed:
                snapshot.complete.add((service, region))
    if ("s3", "") not in reader.failed:
        snapshot.complete.add(("s3", ""))
    return snapshot


def _regions(reader: _Reader, wanted: list[str] | None) -> list[str]:
    known = set(known_regions())
    answer = reader.call("ec2", HOME_REGION, "DescribeRegions")
    # The list of regions says nothing about the resources of us-east-1.
    reader.failed.discard(("ec2", HOME_REGION))
    if answer is None:
        if wanted:
            return sorted(set(wanted) & known)
        raise ProviderError(
            "AWS refused DescribeRegions, which tells which regions to read: allow "
            "ec2:DescribeRegions, or choose the regions for this account."
        )
    enabled = {region.get("RegionName") for region in answer.get("Regions") or []}
    return sorted((enabled & known) & set(wanted or enabled))


def _name(tags) -> str:
    for tag in tags or []:
        if tag.get("Key") == "Name":
            return str(tag.get("Value", ""))[:120]
    return ""


def open_rules(group: dict) -> list[OpenRule]:
    """The inbound rules of a security group whose source is 0.0.0.0/0 or ::/0 (R13.2)."""
    rules = []
    for permission in group.get("IpPermissions") or []:
        protocol = PROTOCOLS.get(str(permission.get("IpProtocol", "")).lower())
        if protocol is None:
            continue  # ICMP and other protocols carry no ports
        first, last = permission.get("FromPort"), permission.get("ToPort")
        if protocol == "all" or first is None or last is None or first < 0 or last < 0:
            first, last = 0, 65535
        sources = [
            r.get("CidrIp")
            for r in permission.get("IpRanges") or []
            if r.get("CidrIp") == "0.0.0.0/0"
        ] + [
            r.get("CidrIpv6")
            for r in permission.get("Ipv6Ranges") or []
            if r.get("CidrIpv6") == "::/0"
        ]
        rules.extend(
            OpenRule(
                group=str(group.get("GroupId", "")),
                group_name=str(group.get("GroupName", ""))[:255],
                protocol=protocol,
                first_port=int(first),
                last_port=int(last),
                source=source,
            )
            for source in sources
        )
    return rules


def _machines(instance: dict, region: str) -> list[Machine]:
    """One entry per network interface with a public address (each has its own groups)."""
    name = _name(instance.get("Tags"))
    state = str((instance.get("State") or {}).get("Name", ""))
    found = []
    for interface in instance.get("NetworkInterfaces") or []:
        addresses = [((interface.get("Association") or {}).get("PublicIp") or "")]
        addresses += [item.get("Ipv6Address", "") for item in interface.get("Ipv6Addresses") or []]
        addresses = tuple(a for a in addresses if a)
        if addresses:
            groups = tuple(g.get("GroupId", "") for g in interface.get("Groups") or [])
            found.append(
                Machine(instance.get("InstanceId", ""), name, region, state, addresses, groups)
            )
    if not found and instance.get("PublicIpAddress"):
        groups = tuple(g.get("GroupId", "") for g in instance.get("SecurityGroups") or [])
        found.append(
            Machine(
                instance.get("InstanceId", ""),
                name,
                region,
                state,
                (instance["PublicIpAddress"],),
                groups,
            )
        )
    return found


def _read_region(reader: _Reader, snapshot: Snapshot, region: str) -> None:
    groups = reader.pages("ec2", region, "DescribeSecurityGroups", "SecurityGroups", MAX_ITEMS)
    for group in groups or []:
        key = f"{region}/{group.get('GroupId', '')}"
        snapshot.group_names[key] = str(group.get("GroupName", ""))[:255]
        rules = open_rules(group)
        if rules:
            snapshot.rules[key] = rules
    reservations = reader.pages("ec2", region, "DescribeInstances", "Reservations", MAX_ITEMS)
    for reservation in reservations or []:
        for instance in reservation.get("Instances") or []:
            snapshot.machines.extend(_machines(instance, region))
    addresses = reader.call("ec2", region, "DescribeAddresses") or {}
    for address in addresses.get("Addresses") or []:
        if address.get("PublicIp"):
            attached = address.get("InstanceId") or address.get("NetworkInterfaceId") or ""
            snapshot.addresses.append(Address(address["PublicIp"], region, attached))
    for balancer in (
        reader.pages("elbv2", region, "DescribeLoadBalancers", "LoadBalancers", MAX_ITEMS) or []
    ):
        if balancer.get("Scheme") == "internet-facing":
            snapshot.balancers.append(
                Balancer(
                    name=balancer.get("LoadBalancerName", ""),
                    region=region,
                    kind=balancer.get("Type", ""),
                    dns_name=balancer.get("DNSName", ""),
                    ports=(),
                    groups=tuple(balancer.get("SecurityGroups") or []),
                )
            )
    classic = reader.pages(
        "elb", region, "DescribeLoadBalancers", "LoadBalancerDescriptions", MAX_ITEMS
    )
    for balancer in classic or []:
        if balancer.get("Scheme") == "internet-facing":
            ports = sorted(
                {
                    int(item["Listener"]["LoadBalancerPort"])
                    for item in balancer.get("ListenerDescriptions") or []
                    if (item.get("Listener") or {}).get("LoadBalancerPort")
                }
            )
            snapshot.balancers.append(
                Balancer(
                    name=balancer.get("LoadBalancerName", ""),
                    region=region,
                    kind="classic",
                    dns_name=balancer.get("DNSName", ""),
                    ports=tuple(ports),
                    groups=tuple(balancer.get("SecurityGroups") or []),
                )
            )
    for database in (
        reader.pages("rds", region, "DescribeDBInstances", "DBInstances", MAX_ITEMS) or []
    ):
        endpoint = database.get("Endpoint") or {}
        snapshot.databases.append(
            Database(
                id=database.get("DBInstanceIdentifier", ""),
                region=region,
                engine=database.get("Engine", ""),
                host=endpoint.get("Address", ""),
                port=endpoint.get("Port"),
                public=bool(database.get("PubliclyAccessible")),
                groups=tuple(
                    group.get("VpcSecurityGroupId", "")
                    for group in database.get("VpcSecurityGroups") or []
                    if group.get("Status", "active") == "active"
                ),
            )
        )


def _location(answer: dict) -> str:
    constraint = answer.get("LocationConstraint") or HOME_REGION  # empty means us-east-1
    return "eu-west-1" if constraint == "EU" else constraint  # the oldest name of eu-west-1


def _settings(answer: dict | None) -> set[str]:
    block = (answer or {}).get("PublicAccessBlockConfiguration") or {}
    return {name for name in GUARDRAILS if block.get(name)}


def _read_storage(reader: _Reader, snapshot: Snapshot, account_id: str) -> None:
    buckets = reader.pages("s3", HOME_REGION, "ListBuckets", "Buckets", MAX_BUCKETS)
    if buckets is None or ("s3", HOME_REGION) in reader.failed:
        # Without the whole list, a bucket missing from it may still exist.
        reader.failed.add(("s3", ""))
    if buckets is None:
        return
    account = reader.call("s3control", HOME_REGION, "GetPublicAccessBlock", AccountId=account_id)
    if account is None:
        reader.failed.add(("s3", ""))  # without the account's settings, no bucket can be judged
    account_settings = _settings(account)
    snapshot.storage_guardrails = sorted(account_settings)
    for bucket in buckets:
        name = str(bucket.get("Name", ""))
        region = bucket.get("BucketRegion") or ""
        if not region:
            answer = reader.call("s3", HOME_REGION, "GetBucketLocation", Bucket=name)
            if answer is None:
                snapshot.storage.append(_unknown(name, ""))
                continue
            region = _location(answer)
        if region not in known_regions():
            snapshot.storage.append(_unknown(name, region))
            continue
        block = reader.call("s3", region, "GetPublicAccessBlock", Bucket=name)
        policy = reader.call("s3", region, "GetBucketPolicyStatus", Bucket=name)
        acl = reader.call("s3", region, "GetBucketAcl", Bucket=name)
        ownership = reader.call("s3", region, "GetBucketOwnershipControls", Bucket=name)
        complete = account is not None and None not in (block, policy, acl, ownership)
        snapshot.storage.append(
            judge_bucket(
                name,
                region,
                account_settings | _settings(block),
                policy_public=bool(((policy or {}).get("PolicyStatus") or {}).get("IsPublic")),
                grants=(acl or {}).get("Grants") or [],
                ownership=ownership or {},
                complete=complete,
            )
        )


def _unknown(name: str, region: str) -> Storage:
    return Storage(name, region, False, False, (), (), (), False, False)


def judge_bucket(
    name: str,
    region: str,
    guardrails: set[str],
    *,
    policy_public: bool,
    grants: list[dict],
    ownership: dict,
    complete: bool = True,
) -> Storage:
    """Whether anyone can reach the bucket, and how, as S3 itself decides (R13.1)."""
    rules = (ownership.get("OwnershipControls") or {}).get("Rules") or []
    acls_disabled = any(rule.get("ObjectOwnership") == "BucketOwnerEnforced" for rule in rules)
    reasons, blocked = [], []
    if policy_public:
        if "RestrictPublicBuckets" in guardrails:
            blocked.append(
                "Its bucket policy is public, but RestrictPublicBuckets lets in only AWS services "
                "and your own account."
            )
        else:
            reasons.append("Its bucket policy lets anyone in.")
    granted: dict[str, set[str]] = {}
    for grant in grants:
        grantee = grant.get("Grantee") or {}
        if grantee.get("Type") == "Group" and grantee.get("URI") in GRANTEES:
            granted.setdefault(grantee["URI"], set()).add(str(grant.get("Permission", "")))
    effective: set[str] = set()
    for uri, permissions in sorted(granted.items()):
        known = [PERMISSIONS[p] for p in sorted(permissions) if p in PERMISSIONS]
        what = (", ".join(known[:-1]) + " and " + known[-1]) if len(known) > 1 else "".join(known)
        what = what or "use it"
        if acls_disabled:
            blocked.append(
                f"Its access control list lets {GRANTEES[uri]} {what}, but access control lists "
                "are turned off (bucket owner enforced)."
            )
        elif "IgnorePublicAcls" in guardrails:
            blocked.append(
                f"Its access control list lets {GRANTEES[uri]} {what}, but IgnorePublicAcls makes "
                "S3 ignore it."
            )
        else:
            reasons.append(f"Its access control list lets {GRANTEES[uri]} {what}.")
            effective |= permissions
    return Storage(
        name=name,
        region=region,
        public=bool(reasons),
        write=bool(effective & WRITE_PERMISSIONS),
        reasons=tuple(reasons),
        blocked=tuple(blocked),
        guardrails=tuple(name for name in GUARDRAILS if name in guardrails),
        acls_disabled=acls_disabled,
        complete=complete,
    )
