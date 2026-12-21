"""Connecting cloud accounts, testing them and checking them (ADR 0014)."""

from __future__ import annotations

import logging
import secrets
from datetime import timedelta

from botocore.exceptions import BotoCoreError, ClientError
from celery.exceptions import SoftTimeLimitExceeded
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.utils import timezone

from core.audit import record
from remediation import combinations

from . import analysis, findings
from .models import CloudAccount, CloudCheck
from .providers import aws
from .providers.base import ProviderError, Snapshot
from .training import ACCOUNT_ID as TRAINING_ACCOUNT

logger = logging.getLogger(__name__)
IDENTITY_CACHE_SECONDS = 60 * 60
RUN_TIMEOUT = timedelta(minutes=30)  # a check still "running" after this was cut short
SETUP = "Off: set CLOUD_AWS_ACCESS_KEY_ID and CLOUD_AWS_SECRET_ACCESS_KEY in the environment."


class CloudError(Exception):
    """Something a person can act on, in plain words. Never contains a credential."""


# --- What this platform offers ---------------------------------------------------------------


def access_options(organization) -> dict[str, str]:
    """For each way in: "" when it is available, otherwise why not."""
    if organization.is_training:
        return {
            CloudAccount.Access.ROLE: "",
            CloudAccount.Access.KEYS: "Training organizations read a recorded account.",
        }
    if not aws.configured():
        return {CloudAccount.Access.ROLE: SETUP, CloudAccount.Access.KEYS: SETUP}
    keys = ""
    if aws.keys_organization() != organization.slug:
        keys = (
            "The platform's keys are used only to assume roles: CLOUD_AWS_KEYS_ORGANIZATION does "
            "not name this organization."
        )
    return {CloudAccount.Access.ROLE: "", CloudAccount.Access.KEYS: keys}


def platform_principal(organization) -> str:
    """The identity a role must trust: the platform's own, read once an hour."""
    if organization.is_training:
        return aws.TRAINING_PLATFORM
    keys = aws.platform_keys()
    if keys is None:
        return ""
    cached = cache.get("cloud:aws:platform-principal")
    if cached:
        return cached
    try:
        answer = aws.LiveCaller(keys).call("sts", aws.HOME_REGION, "GetCallerIdentity")
    except (ClientError, BotoCoreError, aws.Refused, aws.TooLarge) as exc:
        logger.warning("Could not read the platform's AWS identity: %s", aws.error_code(exc))
        return ""
    principal = aws.role_principal(str(answer.get("Arn", "")))
    cache.set("cloud:aws:platform-principal", principal, IDENTITY_CACHE_SECONDS)
    return principal


# --- Connecting ------------------------------------------------------------------------------


def _clean(
    organization, *, account_id, access, role_arn, regions, available=True
) -> tuple[str, str, list[str]]:
    account_id = (account_id or "").strip()
    if not aws.ACCOUNT_ID.fullmatch(account_id):
        raise CloudError("An AWS account number has 12 digits.")
    if organization.is_training and account_id != TRAINING_ACCOUNT:
        raise CloudError(f"Training organizations read one recorded account: {TRAINING_ACCOUNT}.")
    why = access_options(organization).get(access)
    if why is None:
        raise CloudError("Choose how the platform reads the account.")
    if why and available:
        raise CloudError(why)
    role_arn = (role_arn or "").strip()
    if access == CloudAccount.Access.ROLE and role_arn:
        # Empty until the role exists: its trust policy needs the external ID made on connecting.
        match = aws.ROLE_ARN.fullmatch(role_arn)
        if not match:
            raise CloudError(
                "A role ARN looks like arn:aws:iam::123456789012:role/PinkwardReadOnly."
            )
        if match.group(1) != account_id:
            raise CloudError("The role must be in the account you connect.")
    elif access != CloudAccount.Access.ROLE:
        role_arn = ""
    unknown = sorted(set(regions) - set(aws.known_regions()))
    if unknown:
        raise CloudError(f"Unknown regions: {', '.join(unknown)}.")
    return account_id, role_arn, sorted(set(regions))


def connect(
    organization, *, account_id, label, access, role_arn, regions, user, request=None
) -> CloudAccount:
    account_id, role_arn, regions = _clean(
        organization, account_id=account_id, access=access, role_arn=role_arn, regions=regions
    )
    try:
        with transaction.atomic():
            account = CloudAccount.objects.create(
                organization=organization,
                account_id=account_id,
                label=(label or "").strip()[:80],
                access=access,
                role_arn=role_arn,
                regions=regions,
                external_id=secrets.token_hex(20),
                created_by=user,
            )
    except IntegrityError:
        raise CloudError("This account is already connected.") from None
    record(
        "cloud.account_connected",
        request=request,
        actor=user,
        organization=organization,
        target=account,
        account=account_id,
        access=access,
        regions=regions,
    )
    return account


def update(
    account: CloudAccount,
    *,
    label,
    regions,
    enabled,
    user,
    role_arn=None,
    read_ai=None,
    request=None,
) -> CloudAccount:
    # The settings stay editable while the way in is unavailable (the platform's keys removed,
    # for example): turning an account off must always work, and a check says why it cannot read.
    _, role_arn, regions = _clean(
        account.organization,
        account_id=account.account_id,
        access=account.access,
        role_arn=account.role_arn if role_arn is None else role_arn,
        regions=regions,
        available=False,
    )
    fields = ["label", "regions", "enabled"]
    if role_arn != account.role_arn:
        # Another role: it must prove again that it requires the external ID.
        account.role_arn, account.verified_at, account.identity = role_arn, None, ""
        fields += ["role_arn", "verified_at", "identity"]
    account.label = (label or "").strip()[:80]
    account.regions = regions
    account.enabled = bool(enabled)
    if read_ai is not None:
        account.read_ai = bool(read_ai)
        fields.append("read_ai")
    account.save(update_fields=fields)
    record(
        "cloud.account_updated",
        request=request,
        actor=user,
        organization=account.organization,
        target=account,
        regions=regions,
        enabled=account.enabled,
        read_ai=account.read_ai,
        role_arn=account.role_arn,
    )
    return account


def remove(account: CloudAccount, *, user, request=None) -> None:
    record(
        "cloud.account_removed",
        request=request,
        actor=user,
        organization=account.organization,
        target=account,
        account=account.account_id,
    )
    account.delete()


# --- Credentials -----------------------------------------------------------------------------


def _keys() -> dict:
    keys = aws.platform_keys()
    if keys is None:
        raise CloudError(SETUP)
    return keys


def _bound(account: CloudAccount) -> None:
    if aws.keys_organization() != account.organization.slug:
        raise CloudError(
            "The platform's keys may read this account only if CLOUD_AWS_KEYS_ORGANIZATION names "
            "this organization."
        )


def _aws_message(exc: Exception, doing: str) -> str:
    code = aws.error_code(exc)
    if code in ("AccessDenied", "AccessDeniedException"):
        return f"AWS refused to {doing} ({code})."
    return f"Could not {doing} ({code})."


def caller_for(account: CloudAccount):
    """Who answers a check: recordings for training, otherwise AWS with the right credentials."""
    if account.organization.is_training:
        return aws.RecordedCaller()
    keys = _keys()
    if account.access == CloudAccount.Access.KEYS:
        _bound(account)
        return aws.LiveCaller(keys)
    if not account.role_arn:
        raise CloudError("Paste the ARN of the role first.")
    if account.verified_at is None:
        raise CloudError("Test the connection first: it proves the role requires the external ID.")
    try:
        temporary = aws.assume_role(
            keys,
            account.role_arn,
            account.external_id,
            account.session_name,
            ai=account.read_ai,
        )
    except (ClientError, BotoCoreError, aws.Refused, aws.TooLarge) as exc:
        raise CloudError(_aws_message(exc, "let the platform assume the role")) from None
    return aws.LiveCaller(temporary)


def verify_connection(account: CloudAccount, *, user=None, request=None) -> CloudAccount:
    """Prove the platform can read the account, and that a role requires its external ID."""
    try:
        identity = _identity(account)
    except CloudError as exc:
        account.last_error = str(exc)[:300]
        account.save(update_fields=["last_error"])
        record(
            "cloud.connection_tested",
            request=request,
            actor=user,
            organization=account.organization,
            target=account,
            passed=False,
            reason=account.last_error,
        )
        raise
    account.verified_at = timezone.now()
    account.identity = identity[:300]
    account.last_error = ""
    account.save(update_fields=["verified_at", "identity", "last_error"])
    record(
        "cloud.connection_tested",
        request=request,
        actor=user,
        organization=account.organization,
        target=account,
        passed=True,
        identity=account.identity,
    )
    return account


def _identity(account: CloudAccount) -> str:
    if account.organization.is_training:
        return _confirm(account, aws.RecordedCaller())
    keys = _keys()
    if account.access == CloudAccount.Access.KEYS:
        _bound(account)
        caller = aws.LiveCaller(keys)
    else:
        if not account.role_arn:
            raise CloudError("Paste the ARN of the role in the settings first.")
        # The confused deputy check (R13.3): without the external ID, AWS must say no.
        try:
            aws.assume_role(keys, account.role_arn, None, account.session_name)
        except ClientError as exc:
            if aws.error_code(exc) not in ("AccessDenied", "AccessDeniedException"):
                raise CloudError(_aws_message(exc, "test the role")) from None
        except (BotoCoreError, aws.Refused, aws.TooLarge) as exc:
            raise CloudError(_aws_message(exc, "test the role")) from None
        else:
            raise CloudError(
                "The role accepts the platform without the external ID, so another customer of "
                "this platform could read your account. Add the sts:ExternalId condition shown "
                "below to its trust policy, then test again."
            )
        caller = caller_for_role(account, keys)
    return _confirm(account, caller)


def _confirm(account: CloudAccount, caller) -> str:
    """The identity the credentials answer with, if they belong to the account."""
    try:
        answer = caller.call("sts", aws.HOME_REGION, "GetCallerIdentity")
    except (ClientError, BotoCoreError, aws.Refused, aws.TooLarge) as exc:
        raise CloudError(_aws_message(exc, "read the identity of the credentials")) from None
    if answer.get("Account") != account.account_id:
        raise CloudError(
            f"These credentials belong to AWS account {answer.get('Account') or 'unknown'}, "
            f"not {account.account_id}."
        )
    return str(answer.get("Arn", ""))


def caller_for_role(account: CloudAccount, keys: dict):
    try:
        temporary = aws.assume_role(
            keys, account.role_arn, account.external_id, account.session_name
        )
    except (ClientError, BotoCoreError, aws.Refused, aws.TooLarge) as exc:
        raise CloudError(
            _aws_message(exc, "let the platform assume the role")
            + " Check the role's trust policy: the principal and the external ID shown below."
        ) from None
    return aws.LiveCaller(temporary)


# --- Checks ----------------------------------------------------------------------------------


def running(account: CloudAccount):
    return account.checks.filter(
        status=CloudCheck.Status.RUNNING, started_at__gte=timezone.now() - RUN_TIMEOUT
    )


def start_check(account: CloudAccount, *, trigger: str, user=None, request=None) -> CloudCheck:
    if running(account).exists():
        raise CloudError("A check of this account is already running.")
    check = CloudCheck.objects.create(
        account=account, organization=account.organization, trigger=trigger, started_by=user
    )
    if request is not None:
        record(
            "cloud.check_started",
            request=request,
            organization=account.organization,
            target=check,
            account=account.account_id,
        )
    return check


def _fail(check: CloudCheck, message: str) -> CloudCheck:
    check.status = CloudCheck.Status.FAILED
    check.error = message[:300]
    check.finished_at = timezone.now()
    check.save(update_fields=["status", "error", "finished_at"])
    account = check.account
    account.last_error = check.error
    account.save(update_fields=["last_error"])
    return check


def summary(snapshot: Snapshot, found: list) -> dict:
    by_type = {kind: sum(1 for e in found if e.type == kind) for kind in analysis.TYPES}
    public_addresses = {a for m in snapshot.machines for a in m.addresses} | {
        a.ip for a in snapshot.addresses
    }
    return {
        "regions": len(snapshot.regions),
        "buckets": len(snapshot.storage),
        "public_buckets": by_type[analysis.STORAGE],
        "unknown_buckets": sum(1 for s in snapshot.storage if not s.complete),
        "addresses": len(public_addresses),
        "open_addresses": by_type[analysis.FIREWALL],
        "balancers": len(snapshot.balancers),
        "databases": len(snapshot.databases),
        "public_databases": by_type[analysis.DATABASE],
        "idle_groups": len(analysis.idle_groups(snapshot)),
        "ai_keys": sum(i.long_lived for i in snapshot.ai_identities),
        "calls": sum(call.count for call in snapshot.calls),
        "errors": len(snapshot.errors),
    }


def run_check(check: CloudCheck) -> CloudCheck:
    """Read the account, then bring its inventory and findings in line. Never raises."""
    account = check.account
    try:
        caller = caller_for(account)
        snapshot = aws.read_account(
            caller, account.account_id, account.regions or None, ai=account.read_ai
        )
    except (CloudError, ProviderError) as exc:
        return _fail(check, str(exc))
    except SoftTimeLimitExceeded:
        return _fail(check, "The check took longer than its time limit and was stopped.")
    except Exception as exc:  # an unexpected answer must not leave the check running
        logger.exception("Cloud check %s failed", check.pk)
        return _fail(check, f"The check failed ({exc.__class__.__name__}).")
    return store(check, snapshot)


def store(check: CloudCheck, snapshot: Snapshot) -> CloudCheck:
    """Bring the inventory and the findings in line with what was read."""
    account = check.account
    found = analysis.exposures(snapshot)
    with transaction.atomic():
        counts = findings.sync(account, check, snapshot, found)
        check.status = (
            CloudCheck.Status.PARTIAL
            if snapshot.errors or snapshot.truncated
            else CloudCheck.Status.DONE
        )
        check.snapshot = snapshot.as_dict()
        check.counts = summary(snapshot, found)
        check.findings_opened = counts["opened"] + counts["reopened"]
        check.findings_resolved = counts["resolved"]
        check.finished_at = timezone.now()
        check.save()
        # Only the latest check keeps the resources it read.
        CloudCheck.objects.filter(account=account).exclude(pk=check.pk).exclude(snapshot={}).update(
            snapshot={}
        )
        if account.last_error:
            account.last_error = ""
            account.save(update_fields=["last_error"])
    combinations.apply(account.organization)
    return check


def latest(account: CloudAccount) -> CloudCheck | None:
    return account.checks.exclude(status=CloudCheck.Status.RUNNING).first()


def due_accounts():
    """Accounts the daily job checks: enabled, ready to read, not training data."""
    accounts = CloudAccount.objects.filter(enabled=True, organization__is_training=False)
    return [
        account
        for account in accounts.select_related("organization")
        if account.access == CloudAccount.Access.KEYS or account.verified_at is not None
    ]
