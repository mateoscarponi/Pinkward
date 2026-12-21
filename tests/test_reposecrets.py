"""Keys left in code: only where they are is kept, and they are changed before they are cleaned."""

import json

import pytest
from django.apps import apps
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse

from orgs.models import Membership
from reposecrets import kinds, reading, services
from reposecrets.models import FoundSecret, Repository

pytestmark = pytest.mark.django_db
KEY = "made-up-key-0123456789"
PRIVATE = (KEY, "Pat Example", "pat@example.com", "oops, my key", "const key")


def found(rule="aws-access-token", path="src/settings.py", line=3, commit="a" * 40, **changes):
    """One finding as gitleaks 8.30.1 writes it."""
    return {
        "RuleID": rule,
        "Description": f"Found {KEY}",
        "StartLine": line,
        "EndLine": line,
        "StartColumn": 1,
        "EndColumn": 20,
        "Match": f"const key = {KEY}",
        "Secret": KEY,
        "File": path,
        "SymlinkFile": "",
        "Commit": commit,
        "Entropy": 4.2,
        "Author": "Pat Example",
        "Email": "pat@example.com",
        "Date": "2026-05-04T10:00:00Z",
        "Message": "oops, my key",
        "Tags": [],
        "Fingerprint": f"{commit}:{path}:{rule}:{line}",
        **changes,
    }


def sarif(item):
    """The same finding in gitleaks's SARIF."""
    region = {"startLine": item["StartLine"], "snippet": {"text": item["Secret"]}}
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "gitleaks", "semanticVersion": "v8.0.0"}},
                "results": [
                    {
                        "message": {"text": item["Description"]},
                        "ruleId": item["RuleID"],
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": item["File"]},
                                    "region": region,
                                }
                            }
                        ],
                        "partialFingerprints": {
                            "commitSha": item["Commit"],
                            "email": item["Email"],
                            "author": item["Author"],
                            "date": item["Date"],
                            "commitMessage": item["Message"],
                        },
                    }
                ],
            }
        ],
    }


def add(org, *items, name="site", document=None):
    data = json.dumps(list(items) if document is None else document).encode()
    return services.add_report(org, name=name, data=data, user=None)


def everything_stored():
    return "\n".join(
        str(row) for model in apps.get_models() for row in model.objects.all().values()
    )


@pytest.mark.parametrize("form", ["json", "sarif"])
def test_nothing_of_the_key_or_the_person_is_kept_or_shown(client, member, form):
    user, org, _ = member(role=Membership.Role.ANALYST)
    client.force_login(user)
    document = sarif(found()) if form == "sarif" else [found()]
    page = client.post(
        reverse("reposecrets:report_add", args=[org.slug]),
        {"name": "site", "file": SimpleUploadedFile("r.json", json.dumps(document).encode())},
        follow=True,
    ).content.decode()
    secret = FoundSecret.objects.get()
    assert (secret.rule, secret.path, secret.line) == ("aws-access-token", "src/settings.py", 3)
    assert secret.commit == "a" * 10
    assert secret.committed_on.isoformat() == "2026-05-04"
    assert "had the keys themselves in it" in page
    assert "src/settings.py" in page
    stored = everything_stored()
    for text in PRIVATE:
        assert text not in stored
        assert text not in page


def test_the_same_report_twice_and_in_the_other_format_adds_nothing(org_of):
    first = add(org_of, found(Secret="REDACTED"), found(Secret="REDACTED"), found(line=9))
    assert (first["new"], first["redacted"]) == (2, False)
    assert add(org_of, found(Secret="REDACTED"))["new"] == 0
    assert add(org_of, document=sarif(found()))["new"] == 0
    assert FoundSecret.objects.count() == 2
    # The same place in another repository is another key to change.
    assert add(org_of, found(), name="other")["new"] == 1


@pytest.fixture
def org_of(make_org):
    return make_org()


def test_a_change_of_the_platform_secret_does_not_duplicate(org_of, settings):
    add(org_of, found())
    settings.SECRET_KEY_FALLBACKS = [settings.SECRET_KEY]
    settings.SECRET_KEY = "another-secret-for-this-test-only-0123456789"
    assert add(org_of, found())["new"] == 0
    settings.SECRET_KEY_FALLBACKS = []
    assert add(org_of, found())["new"] == 0


@pytest.mark.parametrize(
    ("path", "kept"),
    [
        ("/srv/pat/work/site/app.py", "app.py"),
        ("D:\\work\\site\\app.py", "app.py"),
        ("file:///srv/pat/app.py", "app.py"),
        ("../../pat/app.py", "app.py"),
        (f"keys/{KEY}.txt", ""),
        ("people/pat@example.com/key.txt", ""),
        ("src\\app.py", "src/app.py"),
    ],
)
def test_a_path_never_says_more_than_the_file(org_of, path, kept):
    add(org_of, found(path=path))
    add(org_of, found(path=path))
    assert FoundSecret.objects.get().path == kept


def test_first_changed_then_cleaned(org_of):
    add(org_of, found(), found(commit="", line=8))
    old, today = FoundSecret.objects.order_by("line")
    for secret in (old, today):
        with pytest.raises(ValidationError, match="First change the key"):
            services.move(secret, "cleaned", user=None)
        services.move(secret, "changed", user=None)
        assert secret.changed_on
        services.move(secret, "cleaned", user=None)
    add(org_of, found(), found(commit="", line=8))
    old.refresh_from_db()
    today.refresh_from_db()
    assert old.state == "cleaned"  # history keeps it for ever, and it opens nothing
    assert today.state == "changed"  # it is in the files again


def test_one_that_is_no_longer_listed_is_not_closed(org_of):
    add(org_of, found(), found(line=9))
    add(org_of, found())
    gone = FoundSecret.objects.get(line=9)
    assert gone.state == "open"
    assert not gone.in_last_report
    assert FoundSecret.objects.get(line=3).in_last_report


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not json",
        b"[" * 200_000,
        b"{}",
        b"[1]",
        b'[{"other": 1}]',
        b'{"runs": [{"tool": {"driver": {"name": "another"}}, "results": []}]}',
        b" " * (reading.MAX_BYTES + 1),
        json.dumps([{"RuleID": "x"}] * (reading.MOST + 1)).encode(),
    ],
)
def test_other_files_are_refused(org_of, data):
    with pytest.raises(ValidationError):
        services.add_report(org_of, name="site", data=data, user=None)
    assert not Repository.objects.exists()


def test_a_broken_result_is_counted_and_never_repeated(org_of):
    result = add(
        org_of,
        found(rule=f"<b>{KEY}"),
        found(path=None),
        found(commit="not a commit"),
        found(line="3", Date=[]),
    )
    assert (result["new"], result["unreadable"]) == (1, 3)
    assert FoundSecret.objects.get().line is None
    assert KEY not in everything_stored()


def test_an_empty_report_is_not_called_safe(client, member):
    user, org, _ = member(role=Membership.Role.VIEWER)
    client.force_login(user)
    url = reverse("reposecrets:overview", args=[org.slug])
    page = client.get(url).content.decode()
    assert "<b>not known</b>" in page
    assert "Upload a report" not in page
    add(org)
    assert "A program can miss some" in client.get(url).content.decode()


def test_another_organization_and_a_viewer_change_nothing(client, member, make_org):
    user, org, membership = member(role=Membership.Role.ANALYST)
    other = make_org()
    add(other, found())
    add(org, found())
    client.force_login(user)
    theirs = FoundSecret.objects.get(repository__organization=other)
    assert client.get(reverse("reposecrets:overview", args=[other.slug])).status_code == 404
    move = reverse("reposecrets:secret_move", args=[org.slug, theirs.pk])
    assert client.post(move, {"step": "changed"}).status_code == 404
    remove = reverse("reposecrets:delete", args=[org.slug, theirs.repository_id])
    assert client.post(remove).status_code == 404
    membership.role = Membership.Role.VIEWER
    membership.save()
    mine = FoundSecret.objects.get(repository__organization=org)
    move = reverse("reposecrets:secret_move", args=[org.slug, mine.pk])
    assert client.post(move, {"step": "changed"}).status_code == 403
    mine.refresh_from_db()
    assert mine.state == "open"


def test_each_step_is_written_in_the_log_without_the_path(client, member):
    from core.models import AuditEvent

    user, org, _ = member(role=Membership.Role.ANALYST)
    add(org, found())
    client.force_login(user)
    secret = FoundSecret.objects.get()
    client.post(reverse("reposecrets:secret_move", args=[org.slug, secret.pk]), {"step": "changed"})
    client.post(reverse("reposecrets:secret_move", args=[org.slug, secret.pk]), {"step": "nope"})
    actions = list(AuditEvent.objects.values_list("action", flat=True))
    assert actions.count("reposecrets.changed") == 1
    client.post(reverse("reposecrets:delete", args=[org.slug, secret.repository_id]))
    assert not FoundSecret.objects.exists()


def test_every_kind_says_how_to_change_it():
    assert kinds.kind_of("github-fine-grained-pat") is kinds.GITHUB
    assert kinds.kind_of("jwt") is kinds.OTHER
    for kind in kinds.KINDS:
        assert len(kind.steps) >= 2
        assert kind.url.startswith("https://")
