"""The data of the exports: CSV with neutralised formulas, and the JSON report."""

from __future__ import annotations

import csv
import io

from . import services


def safe_cell(value) -> str:
    """Neutralise spreadsheet formulas (CSV injection)."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def csv_text(rows: list[dict]) -> str:
    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({key: safe_cell(value) for key, value in row.items()})
    return buffer.getvalue()


def report_data(organization, report: dict) -> dict:
    """The whole report as data: score, history, metrics, drills, frameworks (with the guidance
    view of HIPAA, PCI DSS, SOC 2 and ISO/IEC 27001) and every item."""
    return {
        "organization": organization.name,
        "generated_at": report["generated_at"].isoformat(),
        "score": report["score"],
        "history": [
            {
                "day": s.day.isoformat(),
                "score": s.score,
                "exposure": s.exposure_score,
                "posture": s.posture_score,
                "detection": s.detection_score,
                "open_findings": s.open_findings,
            }
            for s in report["history"]
        ],
        "metrics": {k: v for k, v in report["metrics"].items() if k != "open_by_priority"},
        "drills": report["drills"],
        "nist_csf": [
            {"function": f["name"], "gaps": f["gaps"], "met": f["met"], "subcategories": f["rows"]}
            for f in report["frameworks"]["functions"]
        ],
        "cis_controls": report["frameworks"]["cis"],
        "compliance": report["compliance"],
        "findings": services.findings_export(organization),
        "posture_checks": services.checks_export(organization),
    }
