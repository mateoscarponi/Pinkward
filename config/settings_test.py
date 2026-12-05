"""Settings used by the test suite. Never use these values anywhere else."""

import os

os.environ.setdefault("DJANGO_ENV", "test")
# A developer's .env (for example LOCAL_MODE=true) must never change what the tests see.
os.environ.setdefault("DJANGO_READ_DOTENV", "false")
os.environ.setdefault("DJANGO_SECRET_KEY", "test-only-not-secret-" + "x" * 40)
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

from .settings import *  # noqa: F403

PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]  # speed; tests only
EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
CELERY_TASK_ALWAYS_EAGER = True
CELERY_BROKER_URL = "memory://"
LOOKALIKE_PACE_SECONDS = 0.0  # look-alike checks never wait between recorded answers
