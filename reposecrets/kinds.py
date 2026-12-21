"""What each kind of key opens and how to change it, by the name of the rule that found it.

The steps follow each provider's own page (research R42). Changing the key comes first always:
taking it out of the code does not stop whoever copied it.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Kind:
    key: str
    label: str
    steps: tuple[str, ...]
    source: str
    url: str


GITHUB_GUIDE = (
    "https://docs.github.com/en/code-security/tutorials/remediate-leaked-secrets/"
    "remediating-a-leaked-secret"
)
AWS = Kind(
    "aws",
    "Amazon Web Services key",
    (
        "Create a second access key for the same user and put it where the old one was used.",
        "Deactivate the old key, and check that everything still works.",
        "Delete the old key. Then look at the bill and the activity log for things nobody of "
        "yours did.",
    ),
    "Amazon: update access keys",
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html",
)
GOOGLE = Kind(
    "google",
    "Google Cloud key",
    (
        "Create a new key and put it where the old one was used.",
        "Delete the old key in the Google Cloud console.",
        "Access that was already given out with it can last some hours more. Look at the activity "
        "log and the bill.",
    ),
    "Google: respond to compromised credentials",
    "https://docs.cloud.google.com/docs/security/compromised-credentials",
)
AZURE = Kind(
    "azure",
    "Microsoft Azure or Entra key",
    (
        "For an application: in Entra ID, App registrations, Certificates and secrets, create a "
        "new client secret, use it, and delete the old one.",
        "For a storage account: move your programs to the second key, then regenerate the one that "
        "leaked. Links signed with the old key stop working.",
        "Look at the sign-in log of that application for places you do not know.",
    ),
    "Microsoft: manage storage account keys",
    "https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage",
)
GITHUB = Kind(
    "github",
    "GitHub token",
    (
        "Its owner opens Settings, Developer settings on GitHub and deletes the token.",
        "Create a new one only if it is still needed, with as little access as possible and an "
        "end date.",
        "Look at the security log of the account and the organization for things nobody did.",
    ),
    "GitHub: remediate a leaked secret",
    GITHUB_GUIDE,
)
GITLAB = Kind(
    "gitlab",
    "GitLab token",
    (
        "Its owner opens the access tokens page on GitLab and chooses Revoke. It stops working at "
        "once.",
        "Create a new one only if it is still needed, with as little access as possible and an "
        "end date.",
    ),
    "GitLab: personal access tokens",
    "https://docs.gitlab.com/user/profile/personal_access_tokens/",
)
PACKAGES = Kind(
    "packages",
    "Token to publish packages",
    (
        "Sign in to the package site (npm, PyPI) and delete the token.",
        "Look at the versions of your packages that were published since the token was in the "
        "code: with it, somebody else could publish in your name.",
        "Create a new one that works only for that package.",
    ),
    "npm: revoke access tokens",
    "https://docs.npmjs.com/revoking-access-tokens/",
)
SLACK = Kind(
    "slack",
    "Slack token or address",
    (
        "Open the app in Slack's settings and revoke its token, or delete the incoming address.",
        "Install the app again to get a new one and put it where the old one was used.",
        "Look at what that app could read: messages may have been copied.",
    ),
    "Slack: security",
    "https://docs.slack.dev/concepts/security/",
)
STRIPE = Kind(
    "stripe",
    "Stripe key",
    (
        "In the Stripe Dashboard choose Rotate on that key and make the old one expire now.",
        "Put the new key where the old one was used, outside the code.",
        "Look at recent refunds and payouts for ones nobody of yours made.",
    ),
    "Stripe: best practices for keys",
    "https://docs.stripe.com/keys-best-practices",
)
PRIVATE_KEY = Kind(
    "private-key",
    "Private key",
    (
        "Find out what it opens: a web site's certificate, a server or a signature.",
        "Create a new pair of keys and put it in place. Remove the old public key from every "
        "server that accepts it.",
        "If it belongs to a certificate, get a new certificate with a new key and then ask for the "
        "old one to be revoked.",
    ),
    "Let's Encrypt: revoke certificates",
    "https://letsencrypt.org/docs/revoking/",
)
OTHER = Kind(
    "other",
    "Other key or password",
    (
        "Open the file and find out which service it belongs to and who uses it.",
        "Sign in to that service, create a new one, use it, and delete the old one.",
        "Look at that service's activity log since the day it was written in the code.",
    ),
    "GitHub: remediate a leaked secret",
    GITHUB_GUIDE,
)
KINDS = (AWS, GOOGLE, AZURE, GITHUB, GITLAB, PACKAGES, SLACK, STRIPE, PRIVATE_KEY, OTHER)
# The rules of gitleaks 8.30.1 start with the name of the provider.
PREFIXES = (
    ("aws", AWS),
    ("gcp", GOOGLE),
    ("azure", AZURE),
    ("github", GITHUB),
    ("gitlab", GITLAB),
    ("npm", PACKAGES),
    ("pypi", PACKAGES),
    ("slack", SLACK),
    ("stripe", STRIPE),
    ("private-key", PRIVATE_KEY),
    ("pkcs12", PRIVATE_KEY),
)


def kind_of(rule: str) -> Kind:
    return next((kind for prefix, kind in PREFIXES if rule.lower().startswith(prefix)), OTHER)
