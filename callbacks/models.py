"""How the organization checks a request by another way, and the drills that try it.

Nothing here says who took part in a drill: only the area, the result and how long it took.
"""

from __future__ import annotations

from django.conf import settings
from django.db import models

from orgs.models import Organization

from .scenes import BY_ID, SITUATIONS, new_word


class Procedure(models.Model):
    """The organization's own rules, in roles and places: never a name or a number."""

    organization = models.OneToOneField(
        Organization, on_delete=models.CASCADE, related_name="callback_procedure"
    )
    known_numbers = models.CharField(max_length=200)
    second_person = models.CharField(max_length=120)
    amount = models.CharField(max_length=40, blank=True)
    waiting_hours = models.PositiveSmallIntegerField(default=24)
    helpers = models.CharField(max_length=200)
    tell = models.CharField(max_length=120)
    written_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    written_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"How {self.organization} checks a request"


class CallbackDrill(models.Model):
    class Area(models.TextChoices):
        MONEY = "money", "Payments and accounts"
        PEOPLE = "people", "People and salaries"
        IT = "it", "Computers and sign-ins"
        CUSTOMERS = "customers", "Reception and customers"
        MANAGEMENT = "management", "Management"
        OTHER = "other", "Another area"

    class Result(models.TextChoices):
        CHECKED = "checked", "The check was made"
        NOT_CHECKED = "not-checked", "The check was not made"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="callback_drills"
    )
    area = models.CharField(max_length=10, choices=Area.choices)
    scene_id = models.CharField(max_length=30)
    word = models.CharField(max_length=60, default=new_word, blank=True)
    started_at = models.DateTimeField()
    done_at = models.DateTimeField(null=True, blank=True)
    result = models.CharField(max_length=11, choices=Result.choices, blank=True)
    minutes = models.PositiveSmallIntegerField(null=True, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return f"{self.get_area_display()} on {self.started_at:%Y-%m-%d}"

    @property
    def scene(self):
        return BY_ID.get(self.scene_id)

    @property
    def situation(self) -> str:
        return SITUATIONS[self.scene.situation] if self.scene else ""
