"""A recorded AWS account for the Saltmarsh Logistics training scenario (ADR 0014, section 8).

The account is AWS's own documentation account, 123456789012, and its answers are recorded in
``recordings/aws/account.json`` in the shapes AWS answers with. Every address comes from a
documentation range (RFC 5737, RFC 3849) and every host name ends in example.net (RFC 2606), so
nothing in it is anyone's. A check reads it through the same reader, analysis and findings as a
real account; nothing leaves the computer.

The story: a website bucket that is public on purpose, an invoices bucket that anyone can also
write to, a private backups bucket, a bucket whose public policy is blocked and a logs bucket
whose public grant is switched off; a web server with SSH and Remote Desktop open to everyone, a
warehouse gateway with Modbus open to everyone, a stopped build server, an Elastic IP nobody
uses; a public load balancer of each kind; and two public databases, one that anyone can try to
reach and one that only the office network can.
"""

from __future__ import annotations

from django.utils import timezone

from .models import CloudAccount, CloudCheck
from .providers import aws

ACCOUNT_ID = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/PinkwardReadOnly"
REGIONS = ["eu-west-1", "us-east-1"]
LABEL = "Production"


def record_training_check(organization, user=None) -> bool:
    """Connect the recorded account and run its first check, once. Returns False if it exists."""
    from . import services

    if CloudAccount.objects.filter(organization=organization).exists():
        return False
    identity = aws.RecordedCaller().call("sts", aws.HOME_REGION, "GetCallerIdentity")
    account = CloudAccount.objects.create(
        organization=organization,
        account_id=ACCOUNT_ID,
        label=LABEL,
        access=CloudAccount.Access.ROLE,
        role_arn=ROLE_ARN,
        regions=REGIONS,
        read_ai=True,
        external_id=f"training-{organization.pk}-recorded-account",
        verified_at=timezone.now(),
        identity=str(identity.get("Arn", "")),
        created_by=user,
    )
    check = services.start_check(account, trigger=CloudCheck.Trigger.TRAINING, user=user)
    services.run_check(check)
    return True
