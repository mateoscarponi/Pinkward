"""Video 11: show management and auditors (report, frameworks, evidence pack, audit log)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "A report for management: the score, its trend and the top risks.",
        "Un reporte para la dirección: el puntaje, su tendencia y los riesgos principales.",
        [("goto", f"{ORG}/reports/"), ("point", "main section >> nth=0")],
        chapter=("The report", "El reporte"),
        poster=True,
    ),
    Beat(
        "The score: exposure counts 50, basic checks 30 and alarms 20.",
        "El puntaje: la exposición vale 50, los chequeos básicos 30 y las alarmas 20.",
        [("scroll", "text=How the score moved"), ("point", "main .table-wrap >> nth=0")],
    ),
    Beat(
        "Your work also counts as evidence for standards like NIST CSF and the CIS Controls.",
        "Tu trabajo también cuenta como evidencia para estándares como NIST CSF y los CIS Controls.",
        [
            ("scroll", "text=NIST Cybersecurity Framework 2.0"),
            ("point", "main .table-wrap >> nth=2"),
        ],
        hold=4,
        chapter=("Standards", "Estándares"),
    ),
    Beat(
        "Download the data, or the evidence pack for your auditor.",
        "Bajá los datos, o el paquete de evidencia para tu auditor.",
        [("top", ""), ("point", "header .actions")],
        chapter=("Evidence pack", "Paquete de evidencia"),
    ),
    Beat(
        "The audit log records every action. Any change to it shows.",
        "El log de auditoría registra cada acción. Cualquier cambio se nota.",
        [("goto", f"{ORG}/reports/audit"), ("point", "main section >> nth=0")],
        hold=4,
        chapter=("Audit log", "Auditoría"),
    ),
    Beat(
        "Metrics count fixed and accepted apart. Accepting is not fixing.",
        "Las métricas cuentan arreglados y aceptados por separado. Aceptar no es arreglar.",
        [("goto", f"{ORG}/metrics/"), ("point", "ul.cards")],
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("report", BEATS))
