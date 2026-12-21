"""Who can spend on AI models in a cloud account, and whether anyone would notice."""

import json

import pytest
from django.urls import reverse

from cloud import analysis, services
from cloud.models import CloudAccount, CloudCheck
from cloud.providers import aws, aws_ai
from cloud.providers.base import Snapshot
from remediation.models import Finding
from tests.test_cloud import ACCOUNT, check_again, recorded, url
from tests.test_inventory_import import verified_scope

IAM = "iam.GetAccountAuthorizationDetails"


def statement(effect="Allow", action="bedrock:InvokeModel", resource="*", **extra) -> dict:
    return {"Effect": effect, "Action": action, "Resource": resource, **extra}


@pytest.mark.parametrize(
    ("statements", "verdict"),
    [
        ([], ""),
        ([statement()], "yes"),
        ([statement(action="*")], "yes"),
        ([statement(action=["s3:*", "Bedrock:Invoke*"])], "yes"),
        ([statement(action="s3:*")], ""),
        ([{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}], "yes"),
        ([{"Effect": "Allow", "NotAction": ["bedrock:*"], "Resource": "*"}], ""),
        ([statement(), statement("Deny", "bedrock:*")], ""),
        ([statement("Deny", "bedrock:*")], ""),
        ([statement(resource="arn:aws:bedrock:*::foundation-model/a")], "limited"),
        ([statement(Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})], "limited"),
        ([statement(), statement("Deny", "*", Condition={"StringNotEquals": {}})], "limited"),
        ([statement("Deny", "bedrock:*", Condition={"StringNotEquals": {}})], ""),
    ],
)
def test_who_may_run_models_follows_the_policies(statements, verdict):
    assert aws_ai.may_invoke(statements) == verdict


def test_a_permissions_boundary_limits_what_a_policy_allows():
    everything = [statement(action="*")]
    assert aws_ai.may_invoke(everything, [statement(action="s3:*")]) == ""
    assert aws_ai.may_invoke(everything, everything) == "yes"
    assert aws_ai.may_invoke(everything, [statement(resource="arn:one")]) == "limited"


def read(caller=None, **options) -> Snapshot:
    return aws.read_account(caller or aws.RecordedCaller(), ACCOUNT, ["eu-west-1"], **options)


def test_nothing_is_read_unless_someone_asked():
    snapshot = read()
    assert not snapshot.ai_checked
    assert not analysis.ai_overview(snapshot)
    assert not {call.service for call in snapshot.calls} & {"iam", "budgets", "bedrock"}


def test_the_recorded_account_shows_its_long_lived_keys():
    snapshot = read(ai=True)
    assert Snapshot.from_dict(json.loads(json.dumps(snapshot.as_dict()))) == snapshot
    overview = analysis.ai_overview(snapshot)
    assert [(i.name, i.keys, i.api_keys, i.limited) for i in overview["long_lived"]] == [
        ("invoice-reader", 1, 0, False),
        ("route-planner", 0, 1, True),
    ]
    assert overview["others"] == 1  # the role, whose keys expire by themselves
    assert overview["unlogged"] == ["eu-west-1"]
    (exposure,) = analysis.ai_exposures(snapshot)
    assert exposure.signals == {"no_alert": True}
    assert "2 long-lived keys of 2 users" in exposure.text
    assert "invoice-reader" not in exposure.text  # names of people stay on the account's page
    stored = json.dumps(snapshot.as_dict())
    assert "AKIA" not in stored
    assert "ACCA" not in stored
    assert "Statement" not in stored


@pytest.mark.parametrize(
    ("budget", "notifies", "covered"),
    [
        ({"BudgetType": "COST"}, True, True),
        ({"BudgetType": "COST"}, False, False),
        ({"BudgetType": "USAGE"}, True, False),
        ({"BudgetType": "COST", "CostFilters": {"Service": ["Amazon Bedrock"]}}, True, True),
        ({"BudgetType": "COST", "CostFilters": {"Service": ["Amazon S3"]}}, True, False),
    ],
)
def test_only_a_budget_that_covers_models_and_alerts_counts(tmp_path, budget, notifies, covered):
    def change(data):
        data["global"]["budgets.DescribeBudgets"] = {
            "Budgets": [{"BudgetName": "All", "TimeUnit": "MONTHLY", **budget}]
        }
        data["global"]["budgets.DescribeBudgetNotificationsForAccount"] = {
            "BudgetNotificationsForAccount": [
                {"BudgetName": "All", "Notifications": [{"Threshold": 80}] if notifies else []}
            ]
        }

    snapshot = read(recorded(tmp_path, change), ai=True)
    assert snapshot.ai_alerts == (["All"] if covered else [])
    (exposure,) = analysis.ai_exposures(snapshot)
    assert exposure.signals == {"no_alert": not covered}


def test_what_could_not_be_read_is_unknown_not_a_gap(tmp_path):
    denied = {"Error": {"Code": "AccessDenied", "Message": "no"}}
    snapshot = read(
        recorded(tmp_path, lambda d: d["global"].update({"budgets.DescribeBudgets": denied})),
        ai=True,
    )
    (exposure,) = analysis.ai_exposures(snapshot)
    assert exposure.signals == {"no_alert": False}
    snapshot = read(recorded(tmp_path, lambda d: d["global"].update({IAM: denied})), ai=True)
    assert not snapshot.read("iam", "")
    assert not analysis.ai_exposures(snapshot)
    assert ("budgets", "") not in snapshot.complete


def test_the_extra_permissions_are_reads_that_cost_nothing():
    base, extra = aws.read_policy(ai=True)["Statement"]
    assert base == aws.read_policy()["Statement"][0]
    assert extra["Action"] == aws.AI_ACTIONS == sorted(aws_ai.WHAT_IT_READS)
    for action in aws.AI_ACTIONS:
        service, _, verb = action.partition(":")
        assert verb.startswith(("Get", "List", "View")), action
        assert service not in ("ce", "cloudwatch"), "AWS bills these per request"


@pytest.mark.django_db
def test_the_finding_opens_urgent_and_closes_only_after_a_complete_read(
    member, tmp_path, monkeypatch, client
):
    from cloud.training import record_training_check

    user, org, _ = member()
    org.is_training = True
    org.save()
    verified_scope(org, "example.com", kind="domain")
    record_training_check(org, user)
    account = CloudAccount.objects.get(organization=org)
    finding = Finding.objects.get(organization=org, fingerprint_id="change:cloud-ai-keys")
    assert finding.priority == "urgent"
    assert finding.asset.identifier == f"aws:{ACCOUNT}"

    client.force_login(user)
    page = client.get(url("account", org, account.pk)).content.decode()
    assert "Who can spend on AI models" in page
    assert "invoice-reader" in page
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "no budget there would send an alert" in page

    denied = {"Error": {"Code": "AccessDenied", "Message": "no"}}
    check_again(
        account, recorded(tmp_path, lambda d: d["global"].update({IAM: denied})), monkeypatch
    )
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN

    def fixed(data):
        data["global"]["iam.ListAccessKeys"]["AccessKeyMetadata"] = []
        data["global"]["iam.ListServiceSpecificCredentials"]["ServiceSpecificCredentials"] = []

    check = check_again(account, recorded(tmp_path, fixed), monkeypatch)
    assert check.status == CloudCheck.Status.DONE
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert "No long-lived key" in finding.resolution
    assert services.latest(account) == check
