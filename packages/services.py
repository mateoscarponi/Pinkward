"""Which package names of an organization look risky (research R30).

The names come from the dependency files people upload and are compared, here, with the whole
public list of each registry. No registry is ever asked about one name.
"""

from __future__ import annotations

from collections import Counter
from datetime import date, timedelta

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from core import background, ratelimit
from core.audit import record
from inventory.importers import clean_text

from . import lists, reading, training
from .models import Ecosystem, PackageChoice, PackageFile, PackageList, PackageName
from .resemblance import Popular
from .verdicts import RISKY, SETTLED_BY_PERSON

FILES_PER_HOUR = 30
MAX_FILES = 50
STALE_AFTER = timedelta(days=3)  # read daily: allow a couple of failures before saying so

Source = PackageName.Source


def _verdict(name: str, ecosystem: str, source: str, public: date | bool | None, like: str) -> str:
    if source == Source.LOCAL:
        return "local"
    if public is False:
        if source == Source.MIXED:
            return "mixed"
        if ecosystem == Ecosystem.NPM and name.startswith("@"):
            return "scope"
        if source == Source.OWN:
            return "unscoped" if ecosystem == Ecosystem.NPM else "own"
        return "missing"
    if like:
        return "typo"
    if public is None:
        return "unknown"
    return "found" if public is True else "new"


def judge(file: PackageFile) -> None:
    """Compare the names of a file with what we know now of the public registry."""
    names = list(file.names.all())
    asked = [item.name for item in names if item.source != Source.LOCAL]
    if file.organization.is_training:
        public, popular = training.look_up(asked), list(training.POPULAR)
    else:
        public = lists.look_up(file.ecosystem, asked)
        known = PackageList.objects.filter(ecosystem=file.ecosystem).first()
        popular = known.popular.splitlines() if known else []
    near = Popular(popular)
    for item in names:
        answer = public.get(item.name)
        item.resembles = near.resembled(item.name)
        item.appeared = answer if isinstance(answer, date) else None
        item.verdict = _verdict(item.name, file.ecosystem, item.source, answer, item.resembles)
    PackageName.objects.bulk_update(names, ["resembles", "appeared", "verdict"], batch_size=200)


@transaction.atomic
def add_file(
    organization, *, project: str, kind: str, data: bytes, own_index: bool, user, request=None
) -> PackageFile:
    """Read a file and keep its names. The same file of the same project replaces the last one."""
    project = clean_text(project, 80)
    if not project:
        raise ValidationError("Write which project the file belongs to.")
    if kind not in PackageFile.Kind.values:
        raise ValidationError("Choose which file it is.")
    if not ratelimit.hit(f"packages:{organization.pk}", limit=FILES_PER_HOUR, window_seconds=3600):
        raise ValidationError("Too many files in an hour. Try again later.")
    try:
        contents = reading.read(kind, data)
    except reading.FileError as exc:
        raise ValidationError(str(exc)) from exc
    files = PackageFile.objects.filter(organization=organization)
    replaces = files.filter(project=project, kind=kind).exists()
    if not replaces and files.count() >= MAX_FILES:
        raise ValidationError(f"There are {MAX_FILES} files already. Remove one first.")
    file, _ = PackageFile.objects.update_or_create(
        organization=organization,
        project=project,
        kind=kind,
        defaults={
            "own_index": own_index,
            "notes": contents.notes,
            "skipped": contents.skipped,
            "uploaded_by": user,
            "uploaded_at": timezone.now(),
        },
    )
    file.names.all().delete()
    PackageName.objects.bulk_create(
        [
            PackageName(
                file=file,
                name=name,
                source=Source.OWN if own_index and source == Source.PUBLIC else source,
            )
            for name, source in contents.names.items()
        ],
        batch_size=500,
    )
    judge(file)
    record(
        "packages.file_added",
        request=request,
        actor=user,
        organization=organization,
        target=file,
        packages=len(contents.names),
    )
    if not organization.is_training:
        transaction.on_commit(lambda: _read_list_once(file.ecosystem))
    return file


def _wanted(ecosystem: str) -> bool:
    return bool(lists.names_url(ecosystem) or lists.popular_url(ecosystem))


def _read_list_once(ecosystem: str) -> None:
    """Lists are fetched only when somebody needs them: with the first file, then daily."""
    from . import tasks

    ready = PackageList.objects.filter(ecosystem=ecosystem, read_at__isnull=False).exists()
    if (
        not ready
        and _wanted(ecosystem)
        and ratelimit.hit(f"package-list:{ecosystem}", limit=1, window_seconds=1800)
    ):
        background.start(tasks.refresh_list, ecosystem)


def used_ecosystems() -> list[str]:
    files = PackageFile.objects.filter(organization__is_training=False)
    kinds = files.order_by().values_list("kind", flat=True).distinct()
    return sorted(e for e in {PackageFile(kind=kind).ecosystem for kind in kinds} if _wanted(e))


def refresh(ecosystem: str, **fetch) -> PackageList:
    """Read the public lists again and compare every file with them."""
    known = lists.sync(ecosystem, **fetch)
    files = PackageFile.objects.filter(organization__is_training=False)
    for file in files.select_related("organization"):
        if file.ecosystem == ecosystem:
            judge(file)
    return known


def groups(organization) -> list[tuple]:
    """Each kind of risk with the names it applies to, the worst first."""
    chosen = set(
        PackageChoice.objects.filter(organization=organization).values_list("ecosystem", "name")
    )
    found: dict[str, list[PackageName]] = {verdict.key: [] for verdict in RISKY}
    names = PackageName.objects.filter(file__organization=organization, verdict__in=list(found))
    for item in names.select_related("file").order_by("name", "file__project"):
        settled = item.verdict in SETTLED_BY_PERSON and (item.file.ecosystem, item.name) in chosen
        if not settled:
            found[item.verdict].append(item)
    return [(verdict, found[verdict.key]) for verdict in RISKY if found[verdict.key]]


def counts(organization) -> Counter:
    names = PackageName.objects.filter(file__organization=organization)
    return Counter(names.order_by().values_list("verdict", flat=True))


def registries(organization) -> list[dict]:
    """How current each public list this organization needs is."""
    if organization.is_training:
        return []
    used = {file.ecosystem for file in PackageFile.objects.filter(organization=organization)}
    known = PackageList.objects.in_bulk()
    result = []
    for ecosystem in sorted(used):
        item = known.get(ecosystem)
        read_at = item.read_at if item else None
        result.append(
            {
                "label": Ecosystem(ecosystem).label,
                "on": bool(lists.names_url(ecosystem)),
                "list": item,
                "stale": bool(read_at and timezone.now() - read_at > STALE_AFTER),
                "popular": bool(item and item.popular),
            }
        )
    return result


def choose(organization, name: PackageName, *, user, request=None) -> PackageChoice:
    """Record that a person checked a name and it is the one they meant."""
    if name.verdict not in SETTLED_BY_PERSON:
        raise ValidationError("Saying that this name is right does not make it safe. Fix it.")
    choice, _ = PackageChoice.objects.get_or_create(
        organization=organization,
        ecosystem=name.file.ecosystem,
        name=name.name,
        defaults={"chosen_by": user},
    )
    record(
        "packages.name_confirmed",
        request=request,
        actor=user,
        organization=organization,
        target=choice,
        name=choice.name,
    )
    return choice
