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
        "Only your proven scopes. No overloading, no password guessing, no breaking in.",
        "Solo tus scopes probados. Nada de saturar, adivinar contraseñas ni forzar la entrada.",
        [("point", "h2:has-text('5. Limits') + ul")],
        hold=4.2,
    ),
    Beat(
        "Every connection is logged, and the emergency stop is always one click away.",
        "Cada conexión queda registrada, y la parada de emergencia está siempre a un clic.",
        [("goto", f"{ORG}/testing/"), ("point", "header .actions")],
        chapter=("Always in control", "Siempre en control"),
    ),
    Beat(
        "Your week: look at what changed, then work through Fix first.",
        "Tu semana: mirá qué cambió y después avanzá con Fix first.",
        [("goto", f"{ORG}/"), ("point", "main .table-wrap >> nth=0")],
        hold=4,
        chapter=("Your routine", "Tu rutina"),
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("safe", BEATS, setup=SETUP))
