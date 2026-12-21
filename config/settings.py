"""Django settings.

All configuration comes from environment variables (see ``.env.example``).
The default environment is ``production``: debug is off, a secret key and
allowed hosts are required, and HTTPS-only cookies and HSTS are enabled.
"""

import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from .env import database_from_url, env_bool, env_int, env_list, env_str, load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
if os.environ.get("DJANGO_READ_DOTENV", "true").lower() != "false":
    load_dotenv(BASE_DIR / ".env")

ENVIRONMENT = env_str("DJANGO_ENV", "production")
if ENVIRONMENT not in {"production", "development", "test"}:
    raise ImproperlyConfigured("DJANGO_ENV must be one of: production, development, test.")
IS_PRODUCTION = ENVIRONMENT == "production"

DEBUG = env_bool("DJANGO_DEBUG", False)
if DEBUG and IS_PRODUCTION:
    raise ImproperlyConfigured("DJANGO_DEBUG must not be enabled when DJANGO_ENV=production.")

SECRET_KEY = env_str("DJANGO_SECRET_KEY", required=True)
if IS_PRODUCTION and len(SECRET_KEY) < 50:
    raise ImproperlyConfigured("DJANGO_SECRET_KEY must be at least 50 characters in production.")
SECRET_KEY_FALLBACKS = env_list("DJANGO_SECRET_KEY_FALLBACKS")

ALLOWED_HOSTS = env_list(
    "DJANGO_ALLOWED_HOSTS", [] if IS_PRODUCTION else ["localhost", "127.0.0.1", "testserver"]
)
if IS_PRODUCTION and not ALLOWED_HOSTS:
    raise ImproperlyConfigured("DJANGO_ALLOWED_HOSTS is required in production.")
if "*" in ALLOWED_HOSTS:
    raise ImproperlyConfigured("Wildcard ALLOWED_HOSTS are not allowed; list each host name.")
CSRF_TRUSTED_ORIGINS = env_list("DJANGO_CSRF_TRUSTED_ORIGINS")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.humanize",
    "allauth",
    "allauth.account",
    "allauth.mfa",
    "allauth.socialaccount",
    "core",
    "accounts",
    "orgs",
    "scopes",
    "knowledge",
    "vulns",
    "inventory",
    "remediation",
    "notices",
    "metrics",
    "detection",
    "intel",
    "posture",
    "validation",
    "drills",
    "reports",
    "monitoring",
    "lookalikes",
    "networks",
    "dmarc",
    "assistant",
    "cloud",
    "integrations",
    "attack_paths",
    "vendors",
    "consulting",
    "brandaudit",
    "disclosure",
    "packages",
    "leaks",
    "receipts",
    "insurance",
    "callbacks",
    "pages",
    "reposecrets",
    "programs",
    "api",
    "gate",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "core.middleware.SecurityHeadersMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "allauth.account.middleware.AccountMiddleware",
    "accounts.middleware.SecondStepMiddleware",
]

# --- Local mode -----------------------------------------------------------------------------
# One person on their own computer uses the platform without signing in: every request from this
# computer is served as a local administrator (core/local_mode.py, `manage.py runlocal`).
LOCAL_MODE = env_bool("LOCAL_MODE", False)
LOCAL_MODE_HOSTS = {"localhost", "127.0.0.1", "[::1]", "testserver"}
if LOCAL_MODE:
    if ENVIRONMENT != "development":
        raise ImproperlyConfigured("LOCAL_MODE is for development only (DJANGO_ENV=development).")
    if not set(ALLOWED_HOSTS) <= LOCAL_MODE_HOSTS:
        raise ImproperlyConfigured(
            "LOCAL_MODE answers on this computer only: DJANGO_ALLOWED_HOSTS may list "
            "localhost, 127.0.0.1 and [::1] only."
        )
    MIDDLEWARE.insert(
        MIDDLEWARE.index("django.contrib.auth.middleware.AuthenticationMiddleware") + 1,
        "core.local_mode.LocalModeMiddleware",
    )

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "core.context_processors.platform",
            ],
        },
    },
]

DATABASES = {
    "default": database_from_url(
        env_str(
            "DATABASE_URL",
            None if IS_PRODUCTION else "sqlite:///db.sqlite3",
            required=IS_PRODUCTION,
        ),
        BASE_DIR,
    )
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
        "OPTIONS": {"min_length": 12},
    },
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"
        if IS_PRODUCTION
        else "django.contrib.staticfiles.storage.StaticFilesStorage"
    },
}
# Outside production, serve static files straight from the source folders (no collectstatic).
WHITENOISE_USE_FINDERS = not IS_PRODUCTION
WHITENOISE_AUTOREFRESH = not IS_PRODUCTION
# Uploaded files are parsed in memory and never stored; keep requests small.
DATA_UPLOAD_MAX_MEMORY_SIZE = 5 * 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 10 * 1024 * 1024

LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "orgs:list"
LOGOUT_REDIRECT_URL = "home"

# --- Second step at sign-in (ADR 0023) ---------------------------------------------------------
# django-allauth checks the codes and passkeys. Accounts are created by the operator, so its
# sign-up, password reset and e-mail pages are off and have no address (accounts/urls.py).
ACCOUNT_ADAPTER = "accounts.adapters.AccountAdapter"
ACCOUNT_SIGNUP_ENABLED = False
ACCOUNT_LOGIN_METHODS = {"username"}
ACCOUNT_SIGNUP_FIELDS = ["username*", "password1*"]
ACCOUNT_EMAIL_VERIFICATION = "none"
ACCOUNT_REAUTHENTICATION_METHODS = ["password", "mfa"]
# Seconds a confirmation counts for before a sensitive change asks again.
ACCOUNT_REAUTHENTICATION_TIMEOUT = 5 * 60
# Per person: whoever is asked for a code already gave the right password. A correct one clears it.
ACCOUNT_RATE_LIMITS = {"login_failed": "5/15m/key", "reauthenticate": "10/15m/user"}
MFA_ADAPTER = "accounts.adapters.SecondStepAdapter"
MFA_SUPPORTED_TYPES = ["totp", "webauthn", "recovery_codes"]
MFA_PASSKEY_LOGIN_ENABLED = False  # a passkey is the second step, never the only one
MFA_ALLOW_UNVERIFIED_EMAIL = True  # nobody signs up, so there is no address to verify
MFA_RECOVERY_CODES_SHOW_ONCE = True
# Also take the code before and the one after: phones' clocks drift. Each still works only once.
MFA_TOTP_TOLERANCE = 1

# --- Single sign-on (ADR 0023) -----------------------------------------------------------------
# Off unless the operator names a provider they already have. It needs all three.
OIDC_ISSUER = (env_str("OIDC_ISSUER", "") or "").strip()
OIDC_CLIENT_ID = (env_str("OIDC_CLIENT_ID", "") or "").strip()
OIDC_CLIENT_SECRET = env_str("OIDC_CLIENT_SECRET", "") or ""
if any([OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET]):
    if not all([OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET]):
        raise ImproperlyConfigured(
            "Single sign-on needs OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET, or none."
        )
    if not OIDC_ISSUER.startswith("https://"):
        raise ImproperlyConfigured("OIDC_ISSUER must start with https://.")
OIDC_NAME = env_str("OIDC_NAME", "") or "single sign-on"  # the words on the button
# Other host names the provider answers from, when they are not the issuer's.
OIDC_EXTRA_HOSTS = env_list("OIDC_EXTRA_HOSTS")
# Only for a provider of your own on a private network.
OIDC_PRIVATE_NETWORK = env_bool("OIDC_PRIVATE_NETWORK", False)
SOCIALACCOUNT_ADAPTER = "accounts.sso.SingleSignOnAdapter"
SOCIALACCOUNT_STORE_TOKENS = False
SOCIALACCOUNT_EMAIL_AUTHENTICATION = False  # accounts/sso.py decides whom an e-mail links
SOCIALACCOUNT_EMAIL_VERIFICATION = "none"
if IS_PRODUCTION:
    ACCOUNT_DEFAULT_HTTP_PROTOCOL = "https"

ADMIN_URL = env_str("DJANGO_ADMIN_URL", "admin/")
if not ADMIN_URL.endswith("/"):
    raise ImproperlyConfigured("DJANGO_ADMIN_URL must end with a slash.")

# --- Caching (also backs rate limiting) -----------------------------------------------------
REDIS_URL = env_str("REDIS_URL")
if REDIS_URL:
    CACHES = {
        "default": {"BACKEND": "django.core.cache.backends.redis.RedisCache", "LOCATION": REDIS_URL}
    }
else:
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}

# --- Security headers and cookies ------------------------------------------------------------
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = env_int("DJANGO_SESSION_COOKIE_AGE", 8 * 60 * 60)
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"

if IS_PRODUCTION:
    SECURE_SSL_REDIRECT = env_bool("DJANGO_SECURE_SSL_REDIRECT", True)
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_HSTS_SECONDS = env_int("DJANGO_SECURE_HSTS_SECONDS", 31_536_000)
    SECURE_HSTS_INCLUDE_SUBDOMAINS = env_bool("DJANGO_SECURE_HSTS_INCLUDE_SUBDOMAINS", True)
    SECURE_HSTS_PRELOAD = env_bool("DJANGO_SECURE_HSTS_PRELOAD", False)
    if env_bool("DJANGO_BEHIND_TLS_PROXY", False):
        SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# HSTS preloading is a long-term commitment for the whole registered domain, so it stays an
# explicit operator decision (DJANGO_SECURE_HSTS_PRELOAD) instead of a default.
SILENCED_SYSTEM_CHECKS = ["security.W021"]

# Strict policy: no inline scripts or styles, no third-party origins.
CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "object-src 'none'",
        *(["upgrade-insecure-requests"] if IS_PRODUCTION else []),
    ]
)
PERMISSIONS_POLICY = (
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), "
    "bluetooth=(), interest-cohort=()"
)

# --- Rate limiting ---------------------------------------------------------------------------
LOGIN_RATE_LIMIT = env_int("LOGIN_RATE_LIMIT", 10)
LOGIN_RATE_WINDOW_SECONDS = env_int("LOGIN_RATE_WINDOW_SECONDS", 15 * 60)

# --- API for programs (ADR 0029) ---------------------------------------------------------------
# Read only, and only with a pass an administrator of the organization made. false: no answers.
API_ENABLED = env_bool("API_ENABLED", True)
API_REQUESTS_PER_MINUTE = max(env_int("API_REQUESTS_PER_MINUTE", 60), 1)

# --- Audit log -------------------------------------------------------------------------------
AUDIT_RETENTION_DAYS = env_int("AUDIT_RETENTION_DAYS", 180)

# --- Celery (JSON only: never pickle) --------------------------------------------------------
CELERY_BROKER_URL = env_str("CELERY_BROKER_URL", REDIS_URL or "memory://")
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_TASK_IGNORE_RESULT = True
CELERY_TASK_TIME_LIMIT = 300
CELERY_TASK_SOFT_TIME_LIMIT = 240
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
# Without a broker (local development), tasks run in the web process.
CELERY_TASK_ALWAYS_EAGER = env_bool("CELERY_TASK_ALWAYS_EAGER", not REDIS_URL and not IS_PRODUCTION)
# Without a broker, long jobs started from a page (test runs, discovery) run in a thread of the
# web process, so the page answers at once (core/background.py). Tests keep them synchronous.
TASKS_IN_THREADS = env_bool("TASKS_IN_THREADS", ENVIRONMENT == "development" and not REDIS_URL)

# --- Email -----------------------------------------------------------------------------------
EMAIL_BACKEND = env_str(
    "DJANGO_EMAIL_BACKEND",
    "django.core.mail.backends.smtp.EmailBackend"
    if IS_PRODUCTION
    else "django.core.mail.backends.console.EmailBackend",
)
EMAIL_HOST = env_str("EMAIL_HOST", "localhost")
EMAIL_PORT = env_int("EMAIL_PORT", 587)
EMAIL_HOST_USER = env_str("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = env_str("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = env_bool("EMAIL_USE_TLS", True)
DEFAULT_FROM_EMAIL = env_str("DEFAULT_FROM_EMAIL", "notifications@localhost")

# --- Logging ---------------------------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": env_str("LOG_LEVEL", "INFO")},
}

# --- Ownership verification (ADR 0001) -------------------------------------------------------
OWNERSHIP_CHALLENGE_TTL_DAYS = env_int("OWNERSHIP_CHALLENGE_TTL_DAYS", 7)
OWNERSHIP_PROOF_TTL_DAYS = env_int("OWNERSHIP_PROOF_TTL_DAYS", 90)
ATTESTATION_TTL_DAYS = env_int("ATTESTATION_TTL_DAYS", 365)
OWNERSHIP_RECHECK_DAYS_BEFORE_EXPIRY = env_int("OWNERSHIP_RECHECK_DAYS_BEFORE_EXPIRY", 7)
# Attestations cannot renew themselves: warn this many days before one ends.
OWNERSHIP_ATTESTATION_WARN_DAYS = env_int("OWNERSHIP_ATTESTATION_WARN_DAYS", 30)
OWNERSHIP_CHECKS_PER_HOUR = env_int("OWNERSHIP_CHECKS_PER_HOUR", 20)
# RFC 5737 / RFC 3849 documentation ranges are allowed outside production for training data.
ALLOW_DOCUMENTATION_RANGES = env_bool("ALLOW_DOCUMENTATION_RANGES", not IS_PRODUCTION)
# Optional resolver list; a validating resolver is recommended.
DNS_RESOLVERS = env_list("DNS_RESOLVERS")
# Resolvers that must agree on an ownership record, asked one by one: at least two have to answer.
# These three are public, free and validate DNSSEC. Empty: DNS_RESOLVERS, or the system's.
OWNERSHIP_RESOLVERS = env_list("OWNERSHIP_RESOLVERS", ["9.9.9.9", "1.1.1.1", "8.8.8.8"])

# --- Active validation (ADR 0006) -----------------------------------------------------------
# Instance-wide switch: false refuses every active test, whatever the organizations configure.
ACTIVE_TESTING_ENABLED = env_bool("ACTIVE_TESTING_ENABLED", True)
# Ceiling for any organization's probe rate. Organizations can only choose a lower value.
ACTIVE_TESTING_MAX_PROBES_PER_MINUTE = min(
    env_int("ACTIVE_TESTING_MAX_PROBES_PER_MINUTE", 300), 600
)
ACTIVE_TESTING_MAX_TARGETS = min(env_int("ACTIVE_TESTING_MAX_TARGETS", 32), 256)
# Addresses per run of the check of a whole network (ADR 0011); the next run continues where
# this one stopped. An unused address answers nothing, so each of its ports waits for the connect
# timeout: 16 addresses take at most about half an hour at the default rate.
ACTIVE_TESTING_SWEEP_ADDRESSES = min(max(env_int("ACTIVE_TESTING_SWEEP_ADDRESSES", 16), 1), 256)
ACTIVE_TESTING_CONNECT_TIMEOUT = 2.0
# Inbound syslog for detection drills (manage.py drill_syslog). Only these sources are read.
DRILL_SYSLOG_HOST = env_str("DRILL_SYSLOG_HOST", "127.0.0.1")
DRILL_SYSLOG_PORT = env_int("DRILL_SYSLOG_PORT", 5514)
DRILL_SYSLOG_SOURCES = env_list("DRILL_SYSLOG_SOURCES") or ["127.0.0.1/32", "::1/128"]
# Optional external engine for level 2. Runs only when all three values are set, the hash matches
# and the binary reports the pinned version.
NUCLEI_BINARY = env_str("NUCLEI_BINARY", "")
NUCLEI_SHA256 = env_str("NUCLEI_SHA256", "")
NUCLEI_VERSION = env_str("NUCLEI_VERSION", "")

# --- Look-alike domains (ADR 0010) ----------------------------------------------------------
# Questions to the certificate logs per check (name searches first, then variants: half for the
# most deceptive, half in turns), DNS checks of look-alikes per check, the age under which a
# certificate counts as new, and the pause between two questions to the logs.
LOOKALIKE_MAX_CT_QUERIES = min(max(env_int("LOOKALIKE_MAX_CT_QUERIES", 30), 0), 200)
LOOKALIKE_MAX_DNS_CHECKS = min(max(env_int("LOOKALIKE_MAX_DNS_CHECKS", 50), 0), 500)
LOOKALIKE_RECENT_CERTIFICATE_DAYS = max(env_int("LOOKALIKE_RECENT_CERTIFICATE_DAYS", 30), 1)
LOOKALIKE_PACE_SECONDS = 2.0

# --- Network discovery (ADR 0011) -----------------------------------------------------------
# RIPEstat lists the other prefixes of an AS that carries the organization's name. Its terms
# forbid commercial products built on its data without the RIPE NCC's written permission: turn it
# off when selling a service with Pinkward, or ask them. RIPEstat asks for an identifier
# (``sourceapp``) above 1000 requests a day; leave it empty below that.
NETWORK_ANNOUNCED_PREFIXES = env_bool("NETWORK_ANNOUNCED_PREFIXES", True)
RIPESTAT_SOURCEAPP = env_str("RIPESTAT_SOURCEAPP", "")
# Every route authorization in the world (RPKI), as one CSV file: free, no key, and the same file
# for everybody, so it learns nothing about who asks. Empty, the default: off, because ARIN asks
# whoever uses the authorizations of North America to read and accept its agreement first.
ROUTE_AUTHORIZATIONS_URL = env_str("ROUTE_AUTHORIZATIONS_URL", "")

# --- DMARC aggregate reports (ADR 0012) ----------------------------------------------------
# Limits for every report, uploaded or read from the mailbox: one file as received, one report
# once decompressed, the files inside one zip, the rows of one report and the files of one upload.
DMARC_MAX_FILE_BYTES = min(max(env_int("DMARC_MAX_FILE_BYTES", 5 * 1024 * 1024), 1024), 50 << 20)
DMARC_MAX_XML_BYTES = min(max(env_int("DMARC_MAX_XML_BYTES", 20 * 1024 * 1024), 1024), 200 << 20)
DMARC_MAX_ZIP_MEMBERS = 10
DMARC_MAX_RECORDS = min(max(env_int("DMARC_MAX_RECORDS", 20_000), 1), 200_000)
DMARC_MAX_FILES_PER_UPLOAD = 20
# Reports hold the addresses that sent mail (personal data): keep them as long as the path needs.
DMARC_RETENTION_DAYS = max(env_int("DMARC_RETENTION_DAYS", 180), 30)
# The mailbox the rua address delivers to. Off unless host, user and password are set. The
# password comes from the environment only. Implicit TLS (port 993) with a verified certificate;
# messages are marked as read, never deleted.
DMARC_IMAP_HOST = env_str("DMARC_IMAP_HOST", "") or ""
DMARC_IMAP_PORT = env_int("DMARC_IMAP_PORT", 993)
DMARC_IMAP_USER = env_str("DMARC_IMAP_USER", "") or ""
DMARC_IMAP_PASSWORD = env_str("DMARC_IMAP_PASSWORD", "") or ""
DMARC_IMAP_FOLDER = env_str("DMARC_IMAP_FOLDER", "INBOX") or "INBOX"
DMARC_IMAP_MAX_MESSAGES = min(max(env_int("DMARC_IMAP_MAX_MESSAGES", 50), 1), 500)
DMARC_IMAP_MAX_MESSAGE_BYTES = 10 * 1024 * 1024
DMARC_IMAP_TIMEOUT = 30.0

# --- Remediation assistant (ADR 0013) --------------------------------------------------------
# Drafts that explain a finding and propose its fix, written only from the knowledge base and the
# explanation of the priority. The built-in provider needs nothing. The local one is an Ollama
# server on this computer that lists ASSISTANT_OLLAMA_MODEL. There is no provider that charges.
ASSISTANT_OLLAMA_URL = env_str("ASSISTANT_OLLAMA_URL", "http://127.0.0.1:11434") or ""
ASSISTANT_OLLAMA_MODEL = env_str("ASSISTANT_OLLAMA_MODEL", "") or ""
# Drafts written by a model per organization and hour, and the most tokens one answer may use.
# The token limit is a backstop, not a target: a model's hidden reasoning counts toward it too.
ASSISTANT_DRAFTS_PER_HOUR = min(max(env_int("ASSISTANT_DRAFTS_PER_HOUR", 20), 1), 500)
ASSISTANT_MAX_TOKENS = min(max(env_int("ASSISTANT_MAX_TOKENS", 16000), 500), 64000)

# --- Cloud connector (ADR 0014) ---------------------------------------------------------------
# The platform's own AWS keys, from the environment only (never the database, never AWS's own
# files or profiles). With them the platform assumes each customer's read-only role, which must
# require the external ID shown on its page. The keys read an account directly only for the one
# organization named in CLOUD_AWS_KEYS_ORGANIZATION (its address name). Without keys the
# connector is off and the guard lets no AWS endpoint through.
CLOUD_AWS_ACCESS_KEY_ID = env_str("CLOUD_AWS_ACCESS_KEY_ID", "") or ""
CLOUD_AWS_SECRET_ACCESS_KEY = env_str("CLOUD_AWS_SECRET_ACCESS_KEY", "") or ""
CLOUD_AWS_SESSION_TOKEN = env_str("CLOUD_AWS_SESSION_TOKEN", "") or ""
CLOUD_AWS_KEYS_ORGANIZATION = env_str("CLOUD_AWS_KEYS_ORGANIZATION", "") or ""

# --- Ticket and chat integrations (ADR 0015) ----------------------------------------------------
# Each integration reads its secrets from variables named after its reference, such as
# INTEGRATION_7KQ2M9XD_TOKEN (see integrations/secrets.py and .env.example); none are stored.
# Integrations reach only GitHub's API, the organization's Jira site, Slack, the Teams workflow
# hosts (*.environment.api.powerplatform.com, *.logic.azure.com) or, for a signed webhook, a
# host inside a domain the organization
# verified. Hosts listed here are also allowed for signed webhooks and Teams workflows.
INTEGRATION_WEBHOOK_HOSTS = [
    host.lower().rstrip(".") for host in env_list("INTEGRATION_WEBHOOK_HOSTS")
]

# --- Vendor access register (ADR 0018) -------------------------------------------------------
# Evidence people upload about a vendor (its SOC 2 report, a signed agreement) is kept in the
# database as it came and never opened: at most this big a file, and this much per organization.
VENDOR_EVIDENCE_MAX_BYTES = env_int("VENDOR_EVIDENCE_MAX_BYTES", 10 * 1024 * 1024)
VENDOR_EVIDENCE_QUOTA_BYTES = env_int("VENDOR_EVIDENCE_QUOTA_BYTES", 200 * 1024 * 1024)
VENDOR_EVIDENCE_UPLOADS_PER_HOUR = env_int("VENDOR_EVIDENCE_UPLOADS_PER_HOUR", 30)
# E-mail reminders to the person in charge of an access, before its review or end date and when
# either passes. Never for training organizations; false turns them off everywhere.
VENDOR_REMINDER_EMAILS = env_bool("VENDOR_REMINDER_EMAILS", True)

# E-mail to an organization's administrators when CISA adds a flaw of something it runs to its
# catalogue of exploited flaws. Never for training organizations; false turns it off everywhere.
KEV_ALERT_EMAILS = env_bool("KEV_ALERT_EMAILS", True)

# --- What AI assistants say ------------------------------------------------------------------
# Pasted answers read per organization and hour; each may ask public DNS about up to 20 names.
BRAND_ANSWERS_PER_HOUR = env_int("BRAND_ANSWERS_PER_HOUR", 30)

# --- Consultants (ADR 0019) -------------------------------------------------------------------
# The longest an organization's administrator can let a consultant in at once; they can extend it.
CONSULTANT_GRANT_MAX_DAYS = env_int("CONSULTANT_GRANT_MAX_DAYS", 365)

# --- Imports and vulnerability context ------------------------------------------------------
IMPORT_MAX_BYTES = env_int("IMPORT_MAX_BYTES", 10 * 1024 * 1024)
IMPORT_MAX_ROWS = env_int("IMPORT_MAX_ROWS", 50_000)
KEV_FEED_URL = env_str(
    "KEV_FEED_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
# The flaws ENISA and the EU's national teams confirmed attackers use: free, no key. The whole list
# is fetched, so nobody learns what an organization runs. Empty: off.
EU_KEV_URL = env_str("EU_KEV_URL", "https://euvdservices.enisa.europa.eu/api/kev/dump")
# Until when makers fix each version: endoflife.date, free (MIT), no key. Empty: only the copy
# shipped with the platform.
SUPPORT_DATES_URL = env_str("SUPPORT_DATES_URL", "https://endoflife.date/api/v1/products/full")
# CISA's Vulnrichment: free, public domain, no key. Empty: only the copy shipped with the platform.
CVE_RECORDS_URL = env_str(
    "CVE_RECORDS_URL", "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
)
# The names of every package in PyPI and npm, and the most downloaded ones, to compare dependency
# files with: free, no key. Whole lists, once a day and only once somebody uploads a file, so no
# registry learns what an organization uses. Empty: off, each on its own.
PYPI_NAMES_URL = env_str("PYPI_NAMES_URL", "https://pypi.org/simple/")
PYPI_POPULAR_URL = env_str(
    "PYPI_POPULAR_URL", "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
)
NPM_NAMES_URL = env_str("NPM_NAMES_URL", "https://registry.npmjs.org/all-the-package-names/latest")
# Every breach Have I Been Pwned lists, once a day: free, no key, and the same list for everybody,
# so it learns nothing about who asks. Empty: off.
BREACH_LIST_URL = env_str("BREACH_LIST_URL", "https://haveibeenpwned.com/api/v3/breaches")
NPM_POPULAR_URL = env_str("NPM_POPULAR_URL", "https://registry.npmjs.org/npm-high-impact/latest")
EPSS_CSV_URL = env_str(
    "EPSS_CSV_URL", "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

CELERY_BEAT_SCHEDULE = {
    "purge-expired-audit-events": {
        "task": "core.purge_audit_events",
        "schedule": 24 * 60 * 60,
    },
    "run-posture-checks": {
        "task": "posture.run_scheduled_checks",
        "schedule": 24 * 60 * 60,
    },
    "expire-overdue-drills": {
        "task": "drills.expire_overdue",
        "schedule": 60 * 60,
    },
    # Acceptances that ended, missed deadlines and the retests they schedule.
    "enforce-remediation-deadlines": {
        "task": "remediation.enforce_deadlines",
        "schedule": 60 * 60,
    },
    "refresh-ownership-proofs": {
        "task": "scopes.refresh_ownership_proofs",
        "schedule": 6 * 60 * 60,
    },
    "sync-vulnerability-context": {
        "task": "vulns.sync_vulnerability_context",
        "schedule": 24 * 60 * 60,
    },
    # Asks CISA only whether the catalogue changed, and syncs at once when it did.
    "watch-exploited-flaws": {
        "task": "vulns.watch_kev",
        "schedule": 2 * 60 * 60,
    },
    # The public lists of package names, once somebody uploaded a dependency file.
    "refresh-package-lists": {
        "task": "packages.refresh_lists",
        "schedule": 24 * 60 * 60,
    },
    # Whether the holders of the verified networks authorized the routes that carry them (RPKI).
    "check-network-routes": {
        "task": "networks.check_routes",
        "schedule": 24 * 60 * 60,
    },
    "refresh-breaches": {
        "task": "leaks.refresh_breaches",
        "schedule": 24 * 60 * 60,
    },
    "refresh-notice-outcomes": {
        "task": "notices.refresh_outcomes",
        "schedule": 24 * 60 * 60,
    },
    "purge-old-decoy-events": {
        "task": "intel.purge_old_decoy_events",
        "schedule": 24 * 60 * 60,
    },
    "record-posture-scores": {
        "task": "reports.record_scores",
        "schedule": 24 * 60 * 60,
    },
    # The own check of every verified network, a slice at a time, inside its window (ADR 0011).
    "check-verified-networks": {
        "task": "validation.check_networks",
        "schedule": 60 * 60,
    },
    # The web pages people chose, once a day each, inside the signed hours (ADR 0024).
    "check-web-pages": {
        "task": "pages.check_due_pages",
        "schedule": 60 * 60,
    },
    # DMARC reports from the mailbox, when one is configured (ADR 0012).
    "read-dmarc-mailbox": {
        "task": "dmarc.read_mailbox",
        "schedule": 60 * 60,
    },
    # Senders and findings of every domain with DMARC reports, as days leave the window, and
    # reports past their retention deleted.
    "refresh-dmarc-reports": {
        "task": "dmarc.refresh",
        "schedule": 24 * 60 * 60,
    },
    # What each ticket needs, then the messages to trackers and channels whose time has come.
    "sync-ticket-integrations": {
        "task": "integrations.sync",
        "schedule": 60,
    },
    "purge-old-integration-events": {
        "task": "integrations.purge_events",
        "schedule": 24 * 60 * 60,
    },
    # Vendor accesses past their end date or their review, and the reminders before (ADR 0018).
    "check-vendor-accesses": {
        "task": "vendors.check_accesses",
        "schedule": 24 * 60 * 60,
    },
    # Consultant grants past their end date, or of closed accounts, are closed (ADR 0019).
    "close-consultant-grants": {
        "task": "consulting.close_lapsed_grants",
        "schedule": 24 * 60 * 60,
    },
    # Organizations past their end date leave their program; last month's figures (ADR 0032).
    "run-help-programs": {
        "task": "programs.run_daily",
        "schedule": 24 * 60 * 60,
    },
    # What every connected cloud account exposes (ADR 0014); nothing without one.
    "check-cloud-accounts": {
        "task": "cloud.check_accounts",
        "schedule": 24 * 60 * 60,
    },
    # Discovery of every verified domain, then the posture checks, and what changed since.
    "monitor-attack-surface": {
        "task": "monitoring.run_scheduled_monitoring",
        "schedule": 7 * 24 * 60 * 60,
    },
}

DECOY_EVENT_RETENTION_DAYS = env_int("DECOY_EVENT_RETENTION_DAYS", 180)
# Messages from trackers name the person who closed or reopened a ticket (personal data). The
# ticket's own state keeps what matters; the messages go after this many days. 0 keeps them.
INTEGRATION_EVENT_RETENTION_DAYS = env_int("INTEGRATION_EVENT_RETENTION_DAYS", 180)
# Photos of the surface hold IP addresses (personal data): keep them as long as trends need them.
# 0 keeps every photo; the latest one is always kept.
SURFACE_SNAPSHOT_RETENTION_DAYS = env_int("SURFACE_SNAPSHOT_RETENTION_DAYS", 180)

# --- Notices and metrics ---------------------------------------------------------------------
NOTICE_DAILY_LIMIT_PER_ORG = env_int("NOTICE_DAILY_LIMIT_PER_ORG", 50)
NOTICE_DAILY_LIMIT_PER_RECIPIENT = env_int("NOTICE_DAILY_LIMIT_PER_RECIPIENT", 3)
NOTICE_EXPIRY_DAYS = env_int("NOTICE_EXPIRY_DAYS", 90)
NOTICE_REPLY_TO = env_str("NOTICE_REPLY_TO", "")
CONTACT_LOOKUPS_PER_HOUR = env_int("CONTACT_LOOKUPS_PER_HOUR", 30)
PUBLIC_STATS_MIN_GROUP_SIZE = env_int("PUBLIC_STATS_MIN_GROUP_SIZE", 10)
PUBLIC_STATS_MIN_ORGANIZATIONS = env_int("PUBLIC_STATS_MIN_ORGANIZATIONS", 3)
# Public URL of this instance, included in notices so recipients can verify the sender.
PLATFORM_URL = env_str("PLATFORM_URL", "")

# --- Platform --------------------------------------------------------------------------------
PLATFORM_NAME = env_str("PLATFORM_NAME", "Pinkward")
# The first-run tutorial (tutorial/, served by tutorial/serve.py). The header links to it when set;
# in local mode it defaults to the tutorial's own port on this computer.
TUTORIAL_URL = env_str("TUTORIAL_URL", "http://localhost:8768/" if LOCAL_MODE else "")
# The project's site and repository, linked from every page (core/project.py). In local mode the
# site is the one built on this computer, and an empty REPOSITORY_URL means "where this was cloned".
SITE_URL = env_str("SITE_URL", "http://localhost:8770/" if LOCAL_MODE else "")
REPOSITORY_URL = env_str("REPOSITORY_URL", "")
# Sent with every outbound request so operators can identify the traffic. No personal data.
# Every outbound request, test probes included, names the platform, so an owner reading their
# logs recognises their own tests.
OUTBOUND_USER_AGENT = env_str(
    "OUTBOUND_USER_AGENT", f"{PLATFORM_NAME}/0.2 (owner-authorized testing only)"
)
