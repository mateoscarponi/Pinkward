"""Encrypts what the platform must be able to read back, with keys made from its own secret.

Each use names its *purpose*, so nothing encrypted for one use opens in another. After a change of
``DJANGO_SECRET_KEY`` the old one goes in ``DJANGO_SECRET_KEY_FALLBACKS`` and still opens what it
closed; whatever is closed again uses the new one.
"""

from __future__ import annotations

import base64
from functools import lru_cache

from cryptography.fernet import Fernet, MultiFernet
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings


def _key(secret: str, purpose: bytes) -> bytes:
    derived = HKDF(algorithm=SHA256(), length=32, salt=None, info=purpose).derive(secret.encode())
    return base64.urlsafe_b64encode(derived)


@lru_cache(maxsize=8)
def _box(secrets: tuple[str, ...], purpose: bytes) -> MultiFernet:
    return MultiFernet([Fernet(_key(secret, purpose)) for secret in secrets])


def box(purpose: bytes) -> MultiFernet:
    return _box((settings.SECRET_KEY, *settings.SECRET_KEY_FALLBACKS), purpose)
