"""Video: the summary report (the score and its parts, how it moved, the exports).

The script points at the export buttons without downloading anything.
"""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "One page with your security score, your top risks and your progress, ready to print.",
        "Una página con tu puntaje de seguridad, tus riesgos principales y tu avance, lista para imprimir.",
        [("goto", f"{ORG}/reports/"), ("point", "header.page-head")],
        chapter=("Your security score", "Tu puntaje de seguridad"),
        poster=True,
        hold=5.0,
    ),
    Beat(
        "A score from 0 to 100. It only compares you with yourself.",
        "Un puntaje de 0 a 100. Solo te compara con vos mismo.",
        [("point", ".report-score")],
    ),
    Beat(
        "Three parts: how hidden you are, your settings, and alarms that work.",
        "Tres partes: qué tan oculto estás, tus ajustes y las alarmas que funcionan.",
        [("point", "main ul.cards >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "How hidden starts at 100. Each open problem takes points away.",
        "Qué tan oculto empieza en 100. Cada problema abierto le resta puntos.",
        [("point", "main ul.cards + p.help >> nth=0")],
        hold=4.6,
    ),
    Beat(
        "How the score moved over the last weeks.",
        "Cómo cambió el puntaje en las últimas semanas.",
        [("scroll", "text=How the score moved"), ("point", "main .table-wrap >> nth=0")],
        chapter=("How it moved", "Cómo cambió"),
    ),
    Beat(
        "Fix these first, each one linked to known security standards.",
        "Fix these first, cada uno vinculado a estándares de seguridad conocidos.",
        [("scroll", "text=Fix these first"), ("point", "main .table-wrap >> nth=1")],
        hold=4.6,
    ),
    Beat(
        "Export spreadsheets, a data file, or the evidence pack for your auditor.",
        "Exportá planillas, un archivo de datos o el paquete de evidencia para tu auditor.",
        [("top", None), ("point", "header.page-head .actions")],
        chapter=("Files for auditors", "Archivos para auditores"),
        hold=4.8,
    ),
    Beat(
        "The evidence pack is a ZIP with a fingerprint of each file, so any change shows.",
        "El paquete de evidencia es un ZIP con una huella de cada archivo: cualquier cambio se nota.",
        [("point", "header.page-head .actions a:has-text('Evidence pack')")],
        hold=5.0,
    ),
    Beat(
        "To save the page as a PDF, use your browser's print dialog.",
        "Para guardar la página como PDF, usá el diálogo de impresión del navegador.",
        [("clear", None)],
        hold=4.0,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("report", BEATS))
