"""Video 12: watch it change (surface monitoring)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Every search and check saves a dated snapshot. Changes compares them.",
        "Cada búsqueda y chequeo guarda una foto con fecha. Changes las compara.",
        [("goto", f"{ORG}/changes/"), ("point", "header.page-head")],
        chapter=("Snapshots", "Fotos"),
        poster=True,
    ),
    Beat(
        "Each change in plain words, with what to do first.",
        "Cada cambio en palabras simples, con qué hacer primero.",
        [("point", "ul.changes li >> nth=0")],
        hold=4,
        chapter=("What changed", "Qué cambió"),
    ),
    Beat(
        "A certificate about to expire opens a finding. It closes itself once renewed.",
        "Un certificado por vencer abre un hallazgo. Se cierra solo cuando se renueva.",
        [("point", "ul.changes li >> nth=1")],
    ),
    Beat(
        "Compare with 7, 30 or 90 days ago.",
        "Compará con hace 7, 30 o 90 días.",
        [("click", "nav.segmented a >> nth=1")],
    ),
    Beat(
        "All of this runs by itself every week.",
        "Todo esto corre solo cada semana.",
        [("point", "header .actions")],
        chapter=("Every week", "Cada semana"),
    ),
    Beat(
        "The overview shows the same changes every Monday.",
        "El resumen muestra los mismos cambios cada lunes.",
        [("goto", f"{ORG}/"), ("scroll", "#changes-title"), ("point", "ul.changes")],
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("changes", BEATS))
