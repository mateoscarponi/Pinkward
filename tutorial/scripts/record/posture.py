"""Video 4: check the basics (posture)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Posture checks the basics every company needs. It only reads public settings.",
        "Posture revisa lo básico que toda empresa necesita. Solo lee configuraciones públicas.",
        [("goto", f"{ORG}/posture/"), ("point", "header.page-head")],
        chapter=("Posture", "Postura"),
        poster=True,
    ),
    Beat(
        "The score is the share of checks passed. A warning counts half.",
        "El puntaje es la parte de chequeos aprobados. Una advertencia cuenta la mitad.",
        [("point", "ul.cards")],
    ),
    Beat(
        "Each row: what was checked, the result, and the first thing to fix.",
        "Cada fila: qué se revisó, el resultado y lo primero que hay que arreglar.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4.2,
        chapter=("Reading a check", "Leer un chequeo"),
    ),
    Beat(
        "Some checks are about your email, others about your websites.",
        "Algunos chequeos son de tu correo, otros de tus sitios web.",
        [("scroll", "text=vpn.example.com >> nth=0")],
        hold=3.6,
    ),
    Beat(
        "Checks run every day. Changed something? Run them now.",
        "Los chequeos corren todos los días. ¿Cambiaste algo? Correlos ahora.",
        [("top", ""), ("click", "header .actions button")],
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("posture", BEATS))
