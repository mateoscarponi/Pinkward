"""The evidence pack: one ZIP an auditor can check without the platform (ADR 0008).

* ``report.html`` and ``report.json``: the executive report, readable and as data;
* ``findings.csv`` and ``posture-checks.csv``;
* ``evidence/nist-csf-2.0/<subcategory>.json`` and ``evidence/cis-controls-v8/control-NN.json``:
  every piece of evidence for and against each outcome and control;
* ``audit/chain.json``: the verification of the organization's audit chain, with its head hash;
* ``manifest.json``: the SHA-256 and size of every file, and the audit chain's head;
* ``SHA256SUMS``: the same hashes, for ``sha256sum -c SHA256SUMS``.

The pack is built in memory from the standard library (``zipfile``, ``hashlib``). Its manifest
fixes the state of the audit chain at that moment: a later rewrite of the log no longer matches
the head hash in packs that were handed out.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import UTC

from django.template.loader import render_to_string
from django.utils import timezone

from core import audit_chain

from . import exports, services

FORMAT = "breakwater-evidence-pack"
VERSION = 1


def _json(data) -> bytes:
    return (json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")


def chain_report(organization) -> dict:
    report = audit_chain.verify(audit_chain.chain_for(organization.pk))
    return {
        "chain": report.chain,
        "intact": report.ok,
        "events": report.events,
        "first": report.first,
        "last": report.last,
        "head_hash": report.head_hash,
        "broken_at": report.broken_at,
        "reason": report.reason,
        "anchor": report.anchor,
        "verified_at": timezone.now().isoformat(),
    }


def build(organization) -> tuple[bytes, dict]:
    """The ZIP's bytes and its manifest."""
    report = services.executive_report(organization)
    generated = report["generated_at"]
    found = services.evidence(organization)
    chain = chain_report(organization)
    files: dict[str, bytes] = {
        "report.html": render_to_string(
            "reports/evidence_report.html",
            {"organization": organization, "report": report, "chain": chain},
        ).encode("utf-8"),
        "report.json": _json(exports.report_data(organization, report)),
        "findings.csv": exports.csv_text(services.findings_export(organization)).encode("utf-8"),
        "posture-checks.csv": exports.csv_text(services.checks_export(organization)).encode(
            "utf-8"
        ),
        "audit/chain.json": _json(chain),
    }
    for code, row in found["csf"].items():
        files[f"evidence/nist-csf-2.0/{code}.json"] = _json(row)
    for number, row in found["cis"].items():
        files[f"evidence/cis-controls-v8/control-{number:02d}.json"] = _json(row)
    files["README.txt"] = render_to_string(
        "reports/evidence_readme.txt",
        {"organization": organization, "generated": generated, "chain": chain},
    ).encode("utf-8")
    manifest = {
        "format": FORMAT,
        "version": VERSION,
        "organization": organization.name,
        "generated_at": generated.isoformat(),
        "audit_chain": {
            "chain": chain["chain"],
            "intact": chain["intact"],
            "head_hash": chain["head_hash"],
            "last_event": chain["last"],
        },
        "files": [
            {
                "path": path,
                "sha256": hashlib.sha256(content).hexdigest(),
                "bytes": len(content),
            }
            for path, content in sorted(files.items())
        ],
    }
    files["manifest.json"] = _json(manifest)
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(content).hexdigest()}  {path}\n"
        for path, content in sorted(files.items())
    ).encode("utf-8")

    buffer = io.BytesIO()
    stamp = generated.astimezone(UTC).timetuple()[:6]
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in sorted(files.items()):
            info = zipfile.ZipInfo(path, date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content)
    return buffer.getvalue(), manifest


def filename(organization) -> str:
    return f"evidence-{organization.slug}-{timezone.now():%Y%m%d}.zip"
