from django.conf import settings
from django.db import models

from orgs.models import Organization


class Ecosystem(models.TextChoices):
    PYPI = "pypi", "PyPI (Python)"
    NPM = "npm", "npm (JavaScript)"


class PackageList(models.Model):
    """What we know of a public registry: about its names, never about who asked. The names are in
    ``PackageBucket``."""

    ecosystem = models.CharField(max_length=4, choices=Ecosystem.choices, primary_key=True)
    # The first time the list was read: a name is new only if it appeared after this day.
    since = models.DateField(null=True, blank=True)
    read_at = models.DateTimeField(null=True, blank=True)
    names = models.PositiveIntegerField(default=0)
    version = models.CharField(max_length=40, blank=True)
    popular = models.TextField(blank=True, help_text="Most downloaded first, one per line.")
    error = models.CharField(max_length=255, blank=True)

    def __str__(self) -> str:
        return self.get_ecosystem_display()


class PackageBucket(models.Model):
    """One of the 256 parts of a registry's list: short hashes of its names, sorted, end to end.
    A question reads one part of about 100 KB instead of millions of rows."""

    ecosystem = models.CharField(max_length=4, choices=Ecosystem.choices)
    number = models.PositiveSmallIntegerField()
    names = models.BinaryField()
    # The names that appeared lately, each with the day we first saw it.
    recent = models.BinaryField(default=bytes)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["ecosystem", "number"], name="one_package_bucket_each")
        ]

    def __str__(self) -> str:
        return f"{self.ecosystem} {self.number}"


class PackageFile(models.Model):
    """A dependency file somebody uploaded. The file itself is not kept: only its names are."""

    class Kind(models.TextChoices):
        REQUIREMENTS = "requirements", "requirements.txt"
        PYPROJECT = "pyproject", "pyproject.toml"
        POETRY_LOCK = "poetry-lock", "poetry.lock"
        UV_LOCK = "uv-lock", "uv.lock"
        PACKAGE_JSON = "package", "package.json"
        PACKAGE_LOCK = "package-lock", "package-lock.json"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="package_files"
    )
    project = models.CharField(max_length=80)
    kind = models.CharField(max_length=12, choices=Kind.choices)
    own_index = models.BooleanField(default=False)
    skipped = models.PositiveIntegerField(default=0, help_text="Entries that could not be read.")
    # What the file itself shows: "extra-index", "password", "other-files".
    notes = models.JSONField(default=list, blank=True)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    uploaded_at = models.DateTimeField()

    class Meta:
        ordering = ["project", "kind"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "project", "kind"], name="one_package_file_each"
            )
        ]

    def __str__(self) -> str:
        return f"{self.project}: {self.get_kind_display()}"

    @property
    def ecosystem(self) -> str:
        javascript = self.kind in (self.Kind.PACKAGE_JSON, self.Kind.PACKAGE_LOCK)
        return Ecosystem.NPM if javascript else Ecosystem.PYPI


class PackageName(models.Model):
    """A package a file asks for, and what the public lists say of its name."""

    class Source(models.TextChoices):
        PUBLIC = "public", "The public registry"
        OWN = "own", "An index of your own"
        MIXED = "mixed", "Several indexes at once"
        LOCAL = "local", "A folder or an address"

    file = models.ForeignKey(PackageFile, on_delete=models.CASCADE, related_name="names")
    name = models.CharField(max_length=214)
    source = models.CharField(max_length=6, choices=Source.choices, default=Source.PUBLIC)
    verdict = models.CharField(max_length=8, default="unknown")
    resembles = models.CharField(max_length=214, blank=True)
    appeared = models.DateField(null=True, blank=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(fields=["file", "name"], name="one_package_name_per_file")
        ]

    def __str__(self) -> str:
        return self.name


class PackageChoice(models.Model):
    """A person looked at a name that resembles another, or is new, and says it is the right one."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="package_choices"
    )
    ecosystem = models.CharField(max_length=4, choices=Ecosystem.choices)
    name = models.CharField(max_length=214)
    chosen_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    chosen_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["ecosystem", "name"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "ecosystem", "name"], name="one_package_choice_each"
            )
        ]

    def __str__(self) -> str:
        return self.name
