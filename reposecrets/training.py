"""One gitleaks report for the logistics training scenario, read by the real code."""

from __future__ import annotations

import json

from .models import Repository

FOUND = (
    ("aws-access-token", "deploy/old-settings.env", 4, "3f9c2ab17d", "2026-03-11"),
    ("stripe-access-token", "shop/checkout/test_payment.py", 27, "", ""),
    ("private-key", "ops/tracking-server.pem", 1, "a81be0447c", "2025-08-02"),
)


def record_training_secrets(organization, user=None) -> bool:
    """Once. Returns False if it already ran."""
    from . import services

    if Repository.objects.filter(organization=organization).exists():
        return False
    report = [
        {
            "RuleID": rule,
            "File": path,
            "StartLine": line,
            "Commit": commit,
            "Date": day,
            "Secret": "REDACTED",
        }
        for rule, path, line, commit, day in FOUND
    ]
    added = services.add_report(
        organization, name="tracking-site", data=json.dumps(report).encode(), user=user
    )
    services.move(added["repository"].secrets.get(rule="private-key"), "changed", user=user)
    return True
