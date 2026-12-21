"""Video: standards and controls (the warning, what counts, one standard control by control)."""

from _shared import ORG, Beat, record

TITLE = "#compliance-title"
FIRST = "h3[id^='framework-'] >> nth=0"

BEATS = [
    Beat(
        "The report links what Pinkward saw to seven more standards and laws.",
        "El reporte vincula lo que vio Pinkward con siete estándares y leyes más.",
        [("goto", f"{ORG}/reports/"), ("scroll", TITLE), ("point", TITLE)],
        chapter=("Seven standards", "Siete estándares"),
        poster=True,
        hold=4.6,
    ),
    Beat(
        "It is guidance, not a certification. It never says a control is met.",
        "Es una guía, no una certificación. Nunca dice que un control se cumple.",
        [("point", f"{TITLE} ~ p.message")],
        hold=4.8,
    ),
    Beat(
        "Open problems count against a control. Confirmed fixes and passed checks count for it.",
        "Los problemas abiertos cuentan en contra de un control. Los arreglos confirmados, a favor.",
        [("point", f"{TITLE} ~ p.help >> nth=0")],
        hold=5.0,
    ),
    Beat(
        "Each standard says who it is for, and links its official source.",
        "Cada estándar dice para quién es, y enlaza su fuente oficial.",
        [("scroll", FIRST), ("point", FIRST)],
        chapter=("Control by control", "Control por control"),
        hold=4.6,
    ),
    Beat(
        "Each control: its number, what it is about in our words, and its evidence.",
        "Cada control: su número, de qué trata en nuestras palabras, y su evidencia.",
        [("point", "#framework-hipaa ~ .table-wrap >> nth=0")],
        hold=5.0,
    ),
    Beat(
        "Open this to see what counts for each control.",
        "Abrí esto para ver qué cuenta para cada control.",
        [
            ("click", "#framework-hipaa ~ details.explain >> nth=0 >> summary"),
            ("point", "#framework-hipaa ~ details.explain >> nth=0"),
        ],
        hold=4.6,
    ),
    Beat(
        "An accepted risk never counts in your favor. An auditor makes the final call.",
        "Un riesgo aceptado nunca cuenta a tu favor. La última palabra la tiene un auditor.",
        [("clear", None)],
        hold=4.4,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("compliance", BEATS))
