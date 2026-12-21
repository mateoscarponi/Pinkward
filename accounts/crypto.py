"""Encrypts what must be read back to check a code: authenticator-app keys and recovery codes.

The key comes from ``DJANGO_SECRET_KEY``, so a copy of the database alone opens nothing. After a key
change the old one goes in ``DJANGO_SECRET_KEY_FALLBACKS``: it still opens what it closed, and each
person's secrets are closed again with the new one the next time they use their second step.
"""

from __future__ import annotations

import base64
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings

# Separates this use of the platform's secret from every other one. Changing it orphans every
# stored secret.
_PURPOSE = b"second step at sign-in, version 1"


class UnreadableSecret(Exception):
    """No configured key opens it: the platform's secret changed without keeping the old one."""


def _key(secret: str) -> bytes:
    derived = HKDF(algorithm=SHA256(), length=32, salt=None, info=_PURPOSE).derive(secret.encode())
    return base64.urlsafe_b64encode(derived)


@lru_cache(maxsize=4)
def _box(secrets: tuple[str, ...]) -> MultiFernet:
    return MultiFernet([Fernet(_key(secret)) for secret in secrets])


def _current() -> MultiFernet:
    return _box((settings.SECRET_KEY, *settings.SECRET_KEY_FALLBACKS))


def encrypt(text: str) -> str:
    return _current().encrypt(text.encode()).decode("ascii")


def decrypt(token: str) -> str:
    try:
        return _current().decrypt(token.encode()).decode()
    except InvalidToken:
        raise UnreadableSecret from None


def renew(token: str) -> str:
    """The same secret closed with the newest key."""
    return encrypt(decrypt(token))
