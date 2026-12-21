from django.conf import settings
from django.db import models

from orgs.models import Organization


class BrandFact(models.Model):
    """Something of the organization's that no verified scope says: a domain a provider runs for
    it, a phone number it answers."""

    class Kind(models.TextChoices):
        DOMAIN = "domain", "Domain"
        PHONE = "phone", "Phone number"

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="brand_facts"
    )
    kind = models.CharField(max_length=8, choices=Kind.choices)
    value = models.CharField(max_length=253)
    declared_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    declared_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["kind", "value"]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "kind", "value"], name="one_brand_fact_each"
            )
        ]

    def __str__(self) -> str:
        return self.value


class BrandAnswer(models.Model):
    """An answer an AI assistant gave to one of our questions, pasted by a person. Its text is
    read once and not kept: only the addresses and phone numbers in it are."""

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="brand_answers"
    )
    question = models.CharField(max_length=20)
    assistant = models.CharField(max_length=60)
    added_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    added_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-added_at", "-pk"]

    def __str__(self) -> str:
        return f"{self.assistant}: {self.question} ({self.added_at:%Y-%m-%d})"


class BrandClaim(models.Model):
    """An address or a phone number an assistant gave as the organization's."""

    answer = models.ForeignKey(BrandAnswer, on_delete=models.CASCADE, related_name="claims")
    kind = models.CharField(max_length=8, choices=BrandFact.Kind.choices)
    value = models.CharField(max_length=253, help_text="The registrable domain, or the number.")
    host = models.CharField(max_length=253, blank=True)
    # From public DNS when the answer was added; None when nobody needed to ask.
    registered = models.BooleanField(null=True)

    class Meta:
        ordering = ["kind", "value"]
        constraints = [
            models.UniqueConstraint(
                fields=["answer", "kind", "value"], name="one_brand_claim_per_answer"
            )
        ]

    def __str__(self) -> str:
        return self.value
