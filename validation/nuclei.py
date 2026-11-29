"""Optional external engine for level 2 checks.

Breakwater never downloads it. An operator who wants it installs a release, then sets
``NUCLEI_BINARY``, ``NUCLEI_VERSION`` and ``NUCLEI_SHA256``. Before every run the binary is hashed
and refused if it does not match, and it must report the pinned version. Only targets the egress
guard has just authorized are passed, templates with intrusive, denial-of-service, fuzzing,
brute-force or remote-code-execution tags are excluded, and redirects are not followed.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

from django.conf import settings

EXCLUDED_TAGS = ("intrusive", "dos", "fuzz", "bruteforce", "rce")


class EngineUnavailable(Exception):
    pass


def configured() -> bool:
    return bool(settings.NUCLEI_BINARY and settings.NUCLEI_SHA256 and settings.NUCLEI_VERSION)


def verify_binary(runner=subprocess.run) -> Path:
    if not configured():
        raise EngineUnavailable("No external engine is configured.")
    path = Path(settings.NUCLEI_BINARY)
    if not path.is_file():
        raise EngineUnavailable("The configured engine binary does not exist.")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest.lower() != settings.NUCLEI_SHA256.lower():
        raise EngineUnavailable("The engine binary does not match its pinned SHA-256 hash.")
    report = runner(
        [str(path), "-version"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        shell=False,
    )
    reported = f"{report.stdout} {report.stderr}"
    if settings.NUCLEI_VERSION.lstrip("v") not in reported:
        raise EngineUnavailable("The engine binary does not report its pinned version.")
    return path


def command(binary: Path, targets: list[str], *, rate_per_minute: int) -> list[str]:
    per_second = max(1, rate_per_minute // 60)
    return [
        str(binary),
        "-silent",
        "-jsonl",
        "-disable-update-check",
        "-no-interactsh",
        "-exclude-tags",
        ",".join(EXCLUDED_TAGS),
        "-severity",
        "low,medium,high,critical",
        "-rate-limit",
        str(per_second),
        "-concurrency",
        "1",
        "-timeout",
        "5",
        *[arg for target in targets for arg in ("-target", target)],
    ]


def run(targets: list[str], *, rate_per_minute: int, runner=subprocess.run) -> list[dict]:
    """Run the engine on already-authorized URLs and return its findings."""
    if not targets:
        return []
    binary = verify_binary(runner)
    completed = runner(
        command(binary, targets, rate_per_minute=rate_per_minute),
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
        shell=False,
    )
    findings = []
    for line in completed.stdout.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and item.get("matched-at", "").split("://")[-1].split("/")[0]:
            findings.append(
                {
                    "template": str(item.get("template-id", ""))[:80],
                    "name": str((item.get("info") or {}).get("name", ""))[:200],
                    "severity": str((item.get("info") or {}).get("severity", ""))[:16],
                    "matched_at": str(item.get("matched-at", ""))[:300],
                }
            )
    return findings
