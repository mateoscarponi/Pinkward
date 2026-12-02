"""Video 11: show management and auditors (report, frameworks, evidence pack, audit log)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "The executive report prints to PDF: the score, its trend and the top risks.",
        "El reporte ejecutivo se imprime como PDF: el puntaje, su tendencia y los riesgos principales.",
        [("goto", f"{ORG}/reports/"), ("point", "main section >> nth=0")],
        chapter=("The report", "El reporte"),
        poster=True,
    ),
    Beat(
        "Exposure weighs 50, basic checks 30 and detection 20.",
        "La exposición pesa 50, los chequeos básicos 30 y la detección 20.",
        [("scroll", "text=How the score moved"), ("point", "main .table-wrap >> nth=0")],
    ),
    Beat(
        "Every finding, check and test is evidence for NIST CSF 2.0 and the CIS Controls.",
        "Cada hallazgo, chequeo y prueba es evidencia para NIST CSF 2.0 y los CIS Controls.",
        [
            ("scroll", "text=NIST Cybersecurity Framework 2.0"),
            ("point", "main .table-wrap >> nth=2"),
        ],
        hold=4,
        chapter=("Frameworks", "Marcos"),
    ),
    Beat(
        "Export CSV or JSON, or download the evidence pack: every file with its SHA-256.",
        "Exportá CSV o JSON, o bajá el paquete de evidencia: cada archivo con su SHA-256.",
        [("top", ""), ("point", "header .actions")],
        chapter=("Evidence pack", "Paquete de evidencia"),
    ),
    Beat(
        "The audit log is a hash chain: an edited or deleted event shows.",
        "El log de auditoría es una cadena de hashes: un evento editado o borrado se nota.",
        [("goto", f"{ORG}/reports/audit"), ("point", "main section >> nth=0")],
        hold=4,
        chapter=("Audit log", "Auditoría"),
    ),
    Beat(
        "Metrics count fixes and accepted risks apart. Accepting is never fixing.",
        "Las métricas cuentan arreglos y riesgos aceptados por separado. Aceptar nunca es arreglar.",
        [("goto", f"{ORG}/metrics/"), ("point", "ul.cards")],
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("report", BEATS))
