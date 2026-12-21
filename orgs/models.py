from django.conf import settings
from django.db import models


class Organization(models.Model):
    """A tenant: an asset owner, a CERT/CSIRT or a research group.

    Accounts are provisioned by the instance operator; there is no self-service sign-up.
    That keeps the population of users who can hold verified scopes small and known.
    """

    class Kind(models.TextChoices):
        OPERATOR = "operator", "Asset owner or operator"
        CERT = "cert", "CERT / CSIRT"
        RESEARCH = "research", "Research or education"

    class Sector(models.TextChoices):
        WATER = "water", "Water and wastewater"
        ENERGY = "energy", "Energy"
        HEALTHCARE = "healthcare", "Healthcare and public health"
        CHEMICAL = "chemical", "Chemical"
        FUEL = "fuel", "Fuel storage and distribution"
        TRANSPORTATION = "transportation", "Transportation"
        FOOD = "food", "Food and agriculture"
        MANUFACTURING = "manufacturing", "Manufacturing"
        BUILDINGS = "buildings", "Commercial buildings"
        GOVERNMENT = "government", "Government services"
        EDUCATION = "education", "Education"
        OTHER = "other", "Other"

    # Sectors where a compromised controller can directly harm people or the environment.
    LIFE_SAFETY_SECTORS = frozenset(
        {
            Sector.WATER,
            Sector.ENERGY,
            Sector.HEALTHCARE,
            Sector.CHEMICAL,
            Sector.FUEL,
            Sector.TRANSPORTATION,
            Sector.FOOD,
        }
    )

    name = models.CharField(max_length=200, unique=True)
    slug = models.SlugField(max_length=80, unique=True)
    kind = models.CharField(max_length=16, choices=Kind.choices, default=Kind.OPERATOR)
    sector = models.CharField(max_length=32, choices=Sector.choices, default=Sector.OTHER)
    country = models.CharField(max_length=2, blank=True, help_text="ISO 3166-1 alpha-2 code.")
    contribute_to_public_statistics = models.BooleanField(
        default=False,
        help_text="Opt in to k-anonymous public aggregate statistics. Off by default.",
    )
    is_training = models.BooleanField(
        default=False,
        help_text="Synthetic training data: discovery and posture checks answer from recordings, "
        "never from the internet.",
    )
    second_step_due = models.DateField(
        null=True,
        blank=True,
        help_text="From this day, only people with a second step at sign-in open this "
        "organization. Empty: not asked for.",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    @property
    def is_life_safety_sector(self) -> bool:
        return self.sector in self.LIFE_SAFETY_SECTORS


class Membership(models.Model):
    class Role(models.TextChoices):
        VIEWER = "viewer", "Viewer"
        ANALYST = "analyst", "Analyst"
        ADMIN = "admin", "Administrator"

    RANK = {Role.VIEWER: 1, Role.ANALYST: 2, Role.ADMIN: 3}

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="memberships"
    )
    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="memberships"
    )
    role = models.CharField(max_length=16, choices=Role.choices, default=Role.VIEWER)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["user", "organization"], name="unique_membership")
        ]

    def __str__(self) -> str:
        return f"{self.user} @ {self.organization} ({self.role})"

    def has_role(self, minimum: str) -> bool:
        return self.RANK[self.role] >= self.RANK[minimum]
