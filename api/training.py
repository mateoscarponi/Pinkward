"""The training organization's pass: made and ended long ago. It opens nothing, and nobody ever had
its secret, because no program may read training data as if they were real."""

from __future__ import annotations

import hashlib
import secrets
from datetime import timedelta

from django.utils import timezone

from .models import ApiToken


def record_training_pass(organization, user=None) -> bool:
    if ApiToken.objects.filter(organization=organization).exists():
        return False
    now = timezone.now()
    token = ApiToken.objects.create(
        organization=organization,
        name="Weekly numbers for the board",
        permissions=[ApiToken.Permission.SUMMARY],
        prefix=secrets.token_hex(4),
        key_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
        created_by=user,
        expires_at=now + timedelta(days=20),
        revoked_at=now - timedelta(days=3),
        revoked_by=user,
    )
    ApiToken.objects.filter(pk=token.pk).update(created_at=now - timedelta(days=10))
    return True
