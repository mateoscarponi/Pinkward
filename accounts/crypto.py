"""Encrypts what must be read back to check a code: authenticator-app keys and recovery codes.

The key comes from ``DJANGO_SECRET_KEY``, so a copy of the database alone opens nothing. After a key
change the old one goes in ``DJANGO_SECRET_KEY_FALLBACKS``: it still opens what it closed, and each
person's secrets are closed again with the new one the next time they use their second step.
"""

from __future__ import annotations

from cryptography.fernet import InvalidToken

from core.sealing import box

# Separates this use of the platform's secret from every other one. Changing it orphans every
# stored secret.
_PURPOSE = b"second step at sign-in, version 1"


class UnreadableSecret(Exception):
    """No configured key opens it: the platform's secret changed without keeping the old one."""


def encrypt(text: str) -> str:
    return box(_PURPOSE).encrypt(text.encode()).decode("ascii")


def decrypt(token: str) -> str:
    try:
        return box(_PURPOSE).decrypt(token.encode()).decode()
    except InvalidToken:
        raise UnreadableSecret from None


def renew(token: str) -> str:
    """The same secret closed with the newest key."""
    return encrypt(decrypt(token))
