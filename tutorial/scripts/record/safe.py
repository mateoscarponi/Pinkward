"""Video 14: safe by design, every week."""

from _shared import ORG, Beat, record, remember, scope_url

SETUP, OPEN_DOC = remember(
    "doc", lambda page, base: scope_url(page, base, "192.0.2.0/24", "testing") + "rules"
)

BEATS = [
    Beat(
        "The signed rules end with limits that no signature can change.",
        "Las reglas firmadas terminan con límites que ninguna firma puede cambiar.",
        [OPEN_DOC, ("scroll", "text=5. Limits")],
        chapter=("Hard limits", "Límites"),
        poster=True,
    ),
    Beat(
        "Nothing outside a verified scope. No denial of service, brute force or exploits.",
        "Nada fuera de un scope verificado. Ni denegación de servicio, ni fuerza bruta, ni exploits.",
        [("point", "h2:has-text('5. Limits') + ul")],
        hold=4.2,
    ),
    Beat(
        "Every probe is logged, refusals included, and the emergency stop is always one click away.",
        "Cada sonda queda registrada, incluso las rechazadas, y la parada de emergencia está a un clic.",
        [("goto", f"{ORG}/testing/"), ("point", "header .actions")],
        chapter=("Always in control", "Siempre en control"),
    ),
    Beat(
        "Your week: what changed, Fix first, then move each overdue finding forward.",
        "Tu semana: qué cambió, Fix first, y después avanzá cada hallazgo vencido.",
        [("goto", f"{ORG}/"), ("point", "main .table-wrap >> nth=0")],
        hold=4,
        chapter=("Your routine", "Tu rutina"),
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("safe", BEATS, setup=SETUP))
