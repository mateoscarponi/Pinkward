"""Files that should never have been published: secrets, backups, debug pages (research R21).

A short, fixed list of paths, one request each. Each file is recognised by its first bytes, asked
for with ``Range`` so a well-behaved server sends nothing more. The bytes are compared in memory
and dropped: Pinkward records that a file answers, never what it says, and never tries a password
it might hold. A site that answers "yes" to any address is told apart by asking for a name that
cannot exist.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

FIRST_BYTES = 1024
SECRETS = "published-secrets"
DEBUG = "published-debug-page"


@dataclass(frozen=True)
class Forgotten:
    path: str
    sign: re.Pattern
    what: str
    problem: str = SECRETS
    page: bool = False  # the file itself is a web page

    def is_in(self, response) -> bool:
        if response.status not in (200, 206):
            return False
        start = response.body[:FIRST_BYTES]
        if "chunked" in response.headers.get("transfer-encoding", "").lower():
            start = start.partition(b"\r\n")[2]
        html = "text/html" in response.headers.get("content-type", "").lower()
        if not self.page and (html or b"<html" in start.lower()):
            return False
        return self.sign.search(start) is not None


# At least two settings in a row, or one that names a secret.
ENV = re.compile(
    rb"\A(?:\s|#[^\n]*\n)*(?:export )?[A-Z][A-Z0-9_]{1,60}=[^\n]*\n(?:\s|#[^\n]*\n)*(?:export )?"
    rb"[A-Z][A-Z0-9_]{1,60}=|^(?:export )?[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY)[A-Z0-9_]*=",
    re.MULTILINE,
)
GIT = re.compile(rb"\Aref: refs/")
ZIP = re.compile(rb"\APK\x03\x04")
SQL = re.compile(
    rb"\A(?:--[^\n]*\n|/\*[^\n]*\n|\s)*"
    rb"(?:-- (?:MySQL|MariaDB|PostgreSQL database|phpMyAdmin SQL) dump"
    rb"|CREATE TABLE|INSERT INTO|DROP TABLE)",
    re.IGNORECASE,
)
PHP_CONFIG = re.compile(rb"\A\s*<\?php")

FILES = (
    Forgotten("/.git/HEAD", GIT, "the .git folder, with the source code and its history"),
    Forgotten("/.env", ENV, "a settings file (.env), which usually holds passwords and keys"),
    Forgotten("/.env.local", ENV, "a settings file (.env.local)"),
    Forgotten("/.env.production", ENV, "a settings file (.env.production)"),
    Forgotten("/.env.bak", ENV, "a copy of a settings file (.env.bak)"),
    Forgotten("/wp-config.php.bak", PHP_CONFIG, "a copy of the WordPress settings"),
    Forgotten("/backup.zip", ZIP, "a backup (backup.zip)"),
    Forgotten("/backup.sql", SQL, "a copy of a database (backup.sql)"),
    Forgotten("/dump.sql", SQL, "a copy of a database (dump.sql)"),
    Forgotten(
        "/phpinfo.php",
        re.compile(rb"<title>[^<]*phpinfo\(\)", re.IGNORECASE),
        "a page that lists the server's settings (phpinfo.php)",
        DEBUG,
        page=True,
    ),
    Forgotten(
        "/.DS_Store",
        re.compile(rb"\A\x00\x00\x00\x01Bud1"),
        "a list of the folder's file names (.DS_Store)",
        DEBUG,
    ),
)


def impossible_name(path: str) -> str:
    """A name beside *path* that cannot exist, with the same ending."""
    folder, _, name = path.rpartition("/")
    ending = name.rpartition(".")[2]
    return f"{folder}/pinkward-{secrets.token_hex(6)}.{ending}"
