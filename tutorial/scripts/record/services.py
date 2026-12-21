"""Video: open services (the list, one service up close, its context).

The script points at the context form without saving it.
"""

from _shared import ORG, Beat, record

REDIS = "a.row-link:has-text('6379')"

BEATS = [
    Beat(
        "Open services: the programs on your machines that anyone on the internet can reach.",
        "Open services: los programas de tus máquinas que cualquiera en internet puede alcanzar.",
        [("goto", f"{ORG}/inventory/assets/"), ("point", "header.page-head")],
        chapter=("Every open door", "Cada puerta abierta"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "Most urgent first: where it answers, what it is, and when it was last seen.",
        "Lo más urgente primero: dónde responde, qué es y cuándo se vio por última vez.",
        [("point", "main .table-wrap")],
        hold=4.8,
    ),
    Beat(
        "Like this database: anyone who reaches it could read or change its data.",
        "Como esta base de datos: quien llegue a ella podría leer o cambiar sus datos.",
        [("point", f"main tbody tr:has({REDIS})")],
        hold=4.8,
    ),
    Beat(
        "Its page shows the problems found on it, with their priority.",
        "Su página muestra los problemas que tiene, con su prioridad.",
        [("click", REDIS), ("point", "main .table-wrap >> nth=0")],
        chapter=("One service up close", "Un servicio de cerca"),
    ),
    Beat(
        "And what the internet saw: when, and from which source.",
        "Y lo que vio internet: cuándo, y de qué fuente.",
        [("point", "main .table-wrap >> nth=1")],
    ),
    Beat(
        "Tell Pinkward how critical it is, and its problems are sorted again.",
        "Decile a Pinkward qué tan crítico es, y sus problemas se reordenan.",
        [("scroll", "form.card"), ("point", "form.card")],
        chapter=("Add context", "Sumá contexto"),
        hold=4.8,
    ),
    Beat(
        "Don't leave it empty. Safety-critical equipment moves up.",
        "No lo dejes vacío. Un equipo Safety-critical sube de prioridad.",
        [("point", "#id_criticality")],
    ),
    Beat(
        "An administrator can record a protection already in place. That lowers the priority.",
        "Un administrador puede anotar una protección que ya existe. Eso baja la prioridad.",
        [("point", "#id_exposure_control")],
        hold=4.8,
    ),
    Beat(
        "A trap you set on purpose? Tick this box, and it is left out of problems.",
        "¿Es una trampa que pusiste a propósito? Marcá esta casilla, y queda fuera de los problemas.",
        [("point", "form.card > div:has(#id_is_decoy)")],
        hold=4.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("services", BEATS))
