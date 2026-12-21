"""Video: what changed this week (each change and its first fix, the period, the weekly look)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Every week, Pinkward takes a dated photo and tells you what changed.",
        "Cada semana, Pinkward saca una foto con fecha y te dice qué cambió.",
        [("goto", f"{ORG}/changes/"), ("point", "header.page-head")],
        chapter=("What changed", "Qué cambió"),
        poster=True,
    ),
    Beat(
        "Each change in plain words, with its first fix.",
        "Cada cambio en palabras simples, con su primer arreglo.",
        [("point", "ul.changes li >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "A certificate about to expire opens a problem. It closes by itself once renewed.",
        "Un certificado por vencer abre un problema. Se cierra solo cuando se renueva.",
        [("point", "ul.changes li >> nth=1")],
        hold=4.8,
    ),
    Beat(
        "A new name you did not expect? Confirm you know it, or delete it.",
        "¿Un nombre nuevo que no esperabas? Confirmá que lo conocés, o borralo.",
        [("point", "ul.changes li >> nth=2")],
    ),
    Beat(
        "Compare with 7, 30 or 90 days ago.",
        "Compará con hace 7, 30 o 90 días.",
        [("click", "nav.segmented a >> nth=1"), ("point", "nav.segmented")],
        chapter=("Pick the period", "Elegí el período"),
    ),
    Beat(
        "Every look is saved with its date.",
        "Cada mirada queda guardada con su fecha.",
        [("scroll", "text=Past looks"), ("point", "main .table-wrap >> nth=0")],
    ),
    Beat(
        "It runs by itself every week. Run monitoring now looks again at once.",
        "Corre sola cada semana. Run monitoring now vuelve a mirar en el momento.",
        [("top", None), ("point", "header .actions button")],
        chapter=("Every week", "Cada semana"),
    ),
    Beat(
        "Home shows the same changes, so Monday starts here.",
        "Home muestra los mismos cambios: el lunes empieza acá.",
        [("goto", f"{ORG}/"), ("scroll", "ul.changes"), ("point", "ul.changes")],
        hold=4.6,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("changes", BEATS))
