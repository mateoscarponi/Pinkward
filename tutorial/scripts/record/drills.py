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
        "A synthetic log event sends no traffic: one log line for your system to catch.",
        "Un evento de log sintético no manda tráfico: una línea de log para que tu sistema la detecte.",
        [("click", "tr:has-text('6379') button:has-text('Synthetic log event')")],
        hold=3.6,
    ),
    Beat(
        "When the alert arrives, confirm it. Breakwater measures the time to detect.",
        "Cuando llega la alerta, confirmala. Breakwater mide el tiempo de detección.",
        [("click", "button:has-text('Alert received')"), ("point", "ul.cards")],
        chapter=("Coverage", "Cobertura"),
    ),
    Beat(
        "Coverage by attacker technique shows what is tested, missed or untested.",
        "La cobertura por técnica de ataque muestra qué está probado, fallado o sin probar.",
        [("scroll", "text=Coverage by technique"), ("point", "main .table-wrap >> nth=2")],
    ),
    Beat(
        "Detection rules for your own addresses: Suricata for sensors, Sigma for logs.",
        "Reglas de detección para tus direcciones: Suricata para sensores, Sigma para logs.",
        [("goto", f"{ORG}/detection/"), ("point", "header .actions")],
        chapter=("Rules and decoys", "Reglas y señuelos"),
    ),
    Beat(
        "A decoy is a fake system inside your network: any touch is an alert.",
        "Un señuelo es un sistema falso dentro de tu red: cualquier contacto es una alerta.",
        [("goto", f"{ORG}/decoys/"), ("point", "header.page-head")],
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("drills", BEATS))
