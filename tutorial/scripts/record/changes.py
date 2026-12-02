"""Video 12: watch it change (surface monitoring)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Every discovery and check leaves a dated photo. Changes compares them.",
        "Cada descubrimiento y chequeo deja una foto fechada. Changes las compara.",
        [("goto", f"{ORG}/changes/"), ("point", "header.page-head")],
        chapter=("Photos", "Fotos"),
        poster=True,
    ),
    Beat(
        "Each change in plain words, with its first fix and the finding it opened.",
        "Cada cambio en palabras simples, con su primer arreglo y el hallazgo que abrió.",
        [("point", "ul.changes li >> nth=0")],
        hold=4,
        chapter=("What changed", "Qué cambió"),
    ),
    Beat(
        "A certificate about to expire opens a finding that closes by itself once renewed.",
        "Un certificado por vencer abre un hallazgo que se cierra solo cuando se renueva.",
        [("point", "ul.changes li >> nth=1")],
    ),
    Beat(
        "Compare with 7, 30 or 90 days ago.",
        "Compará con hace 7, 30 o 90 días.",
        [("click", "nav.segmented a >> nth=1")],
    ),
    Beat(
        "Monitoring runs every week by itself: discovery, then checks, then the comparison.",
        "El monitoreo corre solo cada semana: descubrimiento, chequeos y comparación.",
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
