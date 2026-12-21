"""Who could spend the account's money on AI models, and whether anyone would notice (research R23).

Thieves use stolen AWS keys to run AI models on the owner's bill. This reads, only when an
administrator turned it on, which identities may run models in Amazon Bedrock, the long-lived keys
among them, the budgets that would send an alert, and whether calls to models are logged.

Every call here is free of charge. Two sources are left out because AWS bills each request: the
Cost Explorer API (which also lists its anomaly alerts) and CloudWatch's metrics.

Policy documents are judged in memory and never stored; key ids are neither stored nor shown.
"""

from __future__ import annotations

import json
from fnmatch import fnmatchcase

from .base import AiIdentity, Snapshot

HOME_REGION = "us-east-1"
MAX_KEY_OWNERS = 200  # users whose keys are read, two or three requests each
INVOKE = ("bedrock:invokemodel", "bedrock:invokemodelwithresponsestream")
BEDROCK = "bedrock.amazonaws.com"

ACTIONS = {
    ("iam", "GetAccountAuthorizationDetails"): "iam:GetAccountAuthorizationDetails",
    ("iam", "ListAccessKeys"): "iam:ListAccessKeys",
    ("iam", "GetAccessKeyLastUsed"): "iam:GetAccessKeyLastUsed",
    ("iam", "ListServiceSpecificCredentials"): "iam:ListServiceSpecificCredentials",
    ("budgets", "DescribeBudgets"): "budgets:ViewBudget",
    ("budgets", "DescribeBudgetNotificationsForAccount"): "budgets:ViewBudget",
    ("bedrock", "GetModelInvocationLoggingConfiguration"): (
        "bedrock:GetModelInvocationLoggingConfiguration"
    ),
}
WHAT_IT_READS = {
    "iam:GetAccountAuthorizationDetails": (
        "The users, roles and their permissions, to see who may run AI models."
    ),
    "iam:ListAccessKeys": "The age of those users' access keys (never the secret part).",
    "iam:GetAccessKeyLastUsed": "When each of those keys was last used, and for which service.",
    "iam:ListServiceSpecificCredentials": "The Bedrock API keys, and whether they ever expire.",
    "budgets:ViewBudget": "The budgets, and whether they send an alert.",
    "bedrock:GetModelInvocationLoggingConfiguration": "Whether calls to AI models are logged.",
}
GLOBAL_ENDPOINTS = ("iam.amazonaws.com", "budgets.amazonaws.com")
ENDPOINTS = ("bedrock.{region}.amazonaws.com",)


def _listed(value) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, list | tuple) else [value]


def _statements(document) -> list[dict]:
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except ValueError:
            return []
    return [s for s in _listed((document or {}).get("Statement")) if isinstance(s, dict)]


def _covers(statement: dict, action: str) -> bool:
    def matches(patterns) -> bool:
        return any(fnmatchcase(action, str(pattern).lower()) for pattern in _listed(patterns))

    if "NotAction" in statement:
        return not matches(statement["NotAction"])
    return matches(statement.get("Action"))


def may_invoke(statements: list[dict], boundary: list[dict] | None = None) -> str:
    """ "yes", "limited" (only under some condition, or only some models) or "" for no.

    A simple reading of IAM's rules. What an AWS organization forbids from above is not visible
    from the account, so a "yes" means that nothing in the account itself stops it.
    """
    best = ""
    for action in INVOKE:
        verdict = _judge(statements, action)
        if verdict and boundary is not None:
            limit = _judge(boundary, action)
            verdict = "yes" if verdict == limit == "yes" else ("limited" if limit else "")
        if verdict == "yes":
            return "yes"
        best = best or verdict
    return best


def _judge(statements: list[dict], action: str) -> str:
    allowed = maybe = limited = False
    for statement in statements:
        if not _covers(statement, action):
            continue
        everything = "NotResource" not in statement and any(
            resource == "*" for resource in _listed(statement.get("Resource", "*"))
        )
        plain = everything and not statement.get("Condition")
        if statement.get("Effect") == "Deny":
            if plain:
                return ""
            limited = True
        elif statement.get("Effect") == "Allow":
            allowed = allowed or plain
            maybe = True
    if not maybe:
        return ""
    return "yes" if allowed and not limited else "limited"


def _identities(details: dict[str, list]) -> list[tuple[str, str, str]]:
    """(kind, name, verdict) of every user and role that may run models."""
    documents: dict[str, list[dict]] = {}
    for policy in details["Policies"]:
        for version in policy.get("PolicyVersionList") or []:
            if version.get("IsDefaultVersion"):
                documents[policy.get("Arn", "")] = _statements(version.get("Document"))

    def attached(entity: dict, inline: str) -> list[dict]:
        statements = []
        for policy in entity.get(inline) or []:
            statements += _statements(policy.get("PolicyDocument"))
        for policy in entity.get("AttachedManagedPolicies") or []:
            statements += documents.get(policy.get("PolicyArn", ""), [])
        return statements

    groups = {g.get("GroupName"): attached(g, "GroupPolicyList") for g in details["Groups"]}
    found = []
    for kind, key, name, inline in (
        ("user", "Users", "UserName", "UserPolicyList"),
        ("role", "Roles", "RoleName", "RolePolicyList"),
    ):
        for entity in details[key]:
            if str(entity.get("Path", "")).startswith("/aws-service-role/"):
                continue  # only AWS's own services can use these
            statements = attached(entity, inline)
            for group in entity.get("GroupList") or []:
                statements += groups.get(group, [])
            boundary = (entity.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")
            limit = documents.get(boundary, []) if boundary else None
            verdict = may_invoke(statements, limit)
            if verdict:
                found.append((kind, str(entity.get(name, ""))[:128], verdict))
    return found


def _day(value) -> str:
    """The date of an answer: a datetime from botocore, a text from a recording."""
    return str(value)[:10] if value else ""


def _keys_of(reader, user: str) -> dict:
    """How many active access keys the user has, the oldest, and the last use for Bedrock."""
    answer = reader.call("iam", HOME_REGION, "ListAccessKeys", UserName=user)
    active = [
        key
        for key in (answer or {}).get("AccessKeyMetadata") or []
        if key.get("Status") == "Active" and key.get("UserName", user) == user
    ]
    used = []
    for key in active:
        last = reader.call(
            "iam", HOME_REGION, "GetAccessKeyLastUsed", AccessKeyId=key.get("AccessKeyId", "")
        )
        last = (last or {}).get("AccessKeyLastUsed") or {}
        if last.get("ServiceName") == "bedrock":
            used.append(_day(last.get("LastUsedDate")))
    return {
        "keys": len(active),
        "oldest_key": min((_day(key.get("CreateDate")) for key in active), default=""),
        "used_bedrock": max(used, default=""),
    }


def _alerts(reader, account_id: str) -> list[str]:
    """The names of the cost budgets that cover AI models and send an alert."""
    budgets = reader.pages(
        "budgets", HOME_REGION, "DescribeBudgets", "Budgets", 1000, AccountId=account_id
    )
    if not budgets:
        return []
    answer = reader.call(
        "budgets", HOME_REGION, "DescribeBudgetNotificationsForAccount", AccountId=account_id
    )
    notifying = {
        item.get("BudgetName")
        for item in (answer or {}).get("BudgetNotificationsForAccount") or []
        if item.get("Notifications")
    }
    names = []
    for budget in budgets:
        filters = {**(budget.get("CostFilters") or {}), **(budget.get("FilterExpression") or {})}
        covers = not filters or "bedrock" in json.dumps(filters, default=str).lower()
        if budget.get("BudgetType") == "COST" and covers and budget.get("BudgetName") in notifying:
            names.append(str(budget["BudgetName"])[:100])
    return sorted(names)


def read(reader, snapshot: Snapshot, account_id: str, bedrock_regions) -> None:
    """Fill the AI part of the snapshot. ``complete`` gets ("iam", "") and ("budgets", "")
    when all of theirs answered."""
    details: dict[str, list] = {}
    for key, kinds, answer in (
        ("Users", ["User"], "UserDetailList"),
        ("Groups", ["Group"], "GroupDetailList"),
        ("Roles", ["Role"], "RoleDetailList"),
        ("Policies", ["LocalManagedPolicy", "AWSManagedPolicy"], "Policies"),
    ):
        items = reader.pages(
            "iam", HOME_REGION, "GetAccountAuthorizationDetails", answer, 5000, Filter=kinds
        )
        if items is None:
            return
        details[key] = items
    identities = _identities(details)
    credentials = reader.call(
        "iam",
        HOME_REGION,
        "ListServiceSpecificCredentials",
        AllUsers=True,
        ServiceName=BEDROCK,
    )
    api_keys: dict[str, list[dict]] = {}
    for item in (credentials or {}).get("ServiceSpecificCredentials") or []:
        if item.get("Status") == "Active" and item.get("ServiceName") == BEDROCK:
            api_keys.setdefault(str(item.get("UserName", "")), []).append(item)
    owners = 0
    for kind, name, verdict in identities:
        facts: dict = {}
        if kind == "user":
            owners += 1
            if owners > MAX_KEY_OWNERS:
                snapshot.truncated.append("ListAccessKeys in the account")
                reader.failed.add(("iam", HOME_REGION))
                break
            facts = _keys_of(reader, name)
            own = api_keys.get(name, [])
            facts["api_keys"] = len(own)
            facts["endless_api_keys"] = sum(1 for key in own if not key.get("ExpirationDate"))
        snapshot.ai_identities.append(AiIdentity(kind, name, verdict == "limited", **facts))
    snapshot.ai_alerts = _alerts(reader, account_id)
    if identities:
        for region in snapshot.regions:
            if region in bedrock_regions:
                answer = reader.call("bedrock", region, "GetModelInvocationLoggingConfiguration")
                if answer is not None:
                    snapshot.ai_logging[region] = bool(answer.get("loggingConfig"))
    for service in ("iam", "budgets"):
        if (service, HOME_REGION) not in reader.failed:
            snapshot.complete.add((service, ""))
