"""Video: alarm drills (the numbers, a synthetic drill and its answer, the coverage table).

The script only launches a "Synthetic log event", which sends no traffic, and never a
"Benign connection".
"""

from _shared import ORG, Beat, record

SYNTHETIC = "tr:has-text('6379') button:has-text('Synthetic log event')"
COVERAGE = "div.panel-head:has-text('Which attack tricks') + .table-wrap"

BEATS = [
    Beat(
        "A drill checks that your alarms really go off, like a fire drill.",
        "Un simulacro revisa que tus alarmas de verdad suenen, como un simulacro de incendio.",
        [("goto", f"{ORG}/drills/"), ("point", "header.page-head")],
        chapter=("Do your alarms work?", "¿Funcionan tus alarmas?"),
        poster=True,
        hold=4.6,
    ),
    Beat(
        "Three numbers: tricks caught, tricks with an alarm, and the usual time to alert.",
        "Tres números: trucos detectados, trucos con alarma y el tiempo habitual hasta la alerta.",
        [("point", "ul.cards")],
        hold=4.8,
    ),
    Beat(
        "One row per service you can drill, with the alarm rule it should trigger.",
        "Una fila por servicio que podés probar, con la regla de alarma que debería saltar.",
        [("point", "main .table-wrap >> nth=0")],
        chapter=("Start a drill", "Lanzá un simulacro"),
        hold=4.8,
    ),
    Beat(
        "A synthetic log event sends no traffic: just one fake line for your alarm.",
        "Un Synthetic log event no manda tráfico: solo una línea falsa para tu alarma.",
        [("point", SYNTHETIC)],
        hold=4.8,
    ),
    Beat(
        "Then tell Pinkward what happened: Alert received, or No alert.",
        "Después contale a Pinkward qué pasó: Alert received, o No alert.",
        [("click", SYNTHETIC), ("point", "button:has-text('Alert received')")],
        hold=4.8,
    ),
    Beat(
        "It times how long the alarm took, and counts the trick as caught.",
        "Mide cuánto tardó la alarma, y cuenta el truco como detectado.",
        [("click", "button:has-text('Alert received')"), ("point", "ul.cards")],
        chapter=("What your alarms catch", "Qué detectan tus alarmas"),
        hold=4.6,
    ),
    Beat(
        "This table shows which attack tricks your alarms catch, miss, or never tried.",
        "Esta tabla muestra qué trucos detectan tus alarmas, cuáles no y cuáles nunca se probaron.",
        [("scroll", COVERAGE), ("point", COVERAGE)],
        hold=4.8,
    ),
    Beat(
        "Your alarm system can also confirm drills by itself, with a signed message.",
        "Tu sistema de alarmas también puede confirmar los simulacros solo, con un mensaje firmado.",
        [("scroll", "details.explain"), ("point", "details.explain")],
        hold=4.6,
    ),
    Beat(
        "Answer every drill. After 24 hours, no answer counts as missed.",
        "Respondé cada simulacro. Después de 24 horas, sin respuesta cuenta como no detectado.",
        [("clear", None)],
        hold=4.0,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("drills", BEATS))
