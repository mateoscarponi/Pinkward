"""Number filters for pages that explain a score in words."""

from __future__ import annotations

import math

from django import template

register = template.Library()


@register.filter
def share_below(percentile) -> str:
    """An EPSS percentile (0 to 1) as the share of scored flaws below it, in percent.

    Rounded down to one decimal, so a flaw is never "higher than 100%" of the others: 0.9996 reads
    99.9 and 0.85 reads 85.
    """
    try:
        value = float(percentile)
    except (TypeError, ValueError):
        return ""
    if math.isnan(value):
        return ""
    share = math.floor(min(max(value, 0.0), 1.0) * 1000) / 10
    share = min(share, 99.9)
    return f"{share:g}"
