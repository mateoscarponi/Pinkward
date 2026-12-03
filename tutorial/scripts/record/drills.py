"""Video 13: check that the alarms ring (drills, rules, decoys)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "A detection drill checks that your alarms ring, like a fire drill.",
        "Un simulacro de detección revisa que tus alarmas suenen, como un simulacro de incendio.",
        [("goto", f"{ORG}/drills/"), ("point", "ul.cards")],
        chapter=("Drills", "Simulacros"),
        poster=True,
    ),
    Beat(
        "The safest drill sends no traffic: just one log line for your alarms to catch.",
        "El simulacro más seguro no manda tráfico: solo una línea de log para que tus alarmas la detecten.",
        [("click", "tr:has-text('6379') button:has-text('Synthetic log event')")],
        hold=3.6,
    ),
    Beat(
        "When the alarm rings, confirm it. Breakwater times how long it took.",
        "Cuando suena la alarma, confirmalo. Breakwater mide cuánto tardó.",
        [("click", "button:has-text('Alert received')"), ("point", "ul.cards")],
        chapter=("Coverage", "Cobertura"),
    ),
    Beat(
        "This table shows which attacks your alarms catch, miss or haven't tried yet.",
        "Esta tabla muestra qué ataques detectan tus alarmas, cuáles no y cuáles faltan probar.",
        [("scroll", "text=Coverage by technique"), ("point", "main .table-wrap >> nth=2")],
    ),
    Beat(
        "Ready-made alarm rules for your addresses, to load into your tools.",
        "Reglas de alarma listas para tus direcciones, para cargar en tus herramientas.",
        [("goto", f"{ORG}/detection/"), ("point", "header .actions")],
        chapter=("Rules and decoys", "Reglas y señuelos"),
    ),
    Beat(
        "A decoy is a fake system. Nobody should touch it, so any visit is an alarm.",
        "Un señuelo es un sistema falso. Nadie debería tocarlo, así que cualquier visita es una alarma.",
        [("goto", f"{ORG}/decoys/"), ("point", "header.page-head")],
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("drills", BEATS))
