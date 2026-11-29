from django.db import models


class PublicSnapshot(models.Model):
    """Public statistics for one month, computed once and then frozen.

    Publishing live figures would let anyone compare two requests and see the moment a single
    organization opened or fixed something, however large the cells are (threat model A6).
    """

    period = models.CharField(max_length=7, unique=True, help_text="Month covered, YYYY-MM.")
    data = models.JSONField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-period"]

    def __str__(self) -> str:
        return f"Public statistics {self.period}"
