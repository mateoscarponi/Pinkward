"""Video 9: test it safely (levels, rules of engagement, window, emergency stop)."""

from _shared import ORG, Beat, record, remember, scope_url

SETUP, OPEN_RULES = remember(
    "rules", lambda page, base: scope_url(page, base, "192.0.2.0/24", "testing")
)

BEATS = [
    Beat(
        "Testing: Breakwater only looks, unless you sign rules that allow more.",
        "Pruebas: Breakwater solo mira, salvo que firmes reglas que permitan más.",
        [("goto", f"{ORG}/testing/"), ("point", "main .table-wrap >> nth=0")],
        chapter=("Levels", "Niveles"),
        poster=True,
    ),
    Beat(
        "Four levels, from just looking (0) to one login attempt (3).",
        "Cuatro niveles, de solo mirar (0) a un intento de login (3).",
        [("click", "details.explain summary"), ("point", "details.explain table")],
        hold=4.2,
    ),
    Beat(
        "The rules say how far, when, how fast, and who can stop it.",
        "Las reglas dicen hasta dónde, cuándo, qué tan rápido y quién puede frenar.",
        [OPEN_RULES, ("point", "aside .card")],
        chapter=("The rules", "Las reglas"),
        hold=3.6,
    ),
    Beat(
        "Any change means signing again. Level 3 also needs a second admin.",
        "Cualquier cambio obliga a firmar de nuevo. El nivel 3 además necesita un segundo administrador.",
        [("point", "form.card")],
    ),
    Beat(
        "Tests only run in the agreed hours. Outside them, nothing is sent.",
        "Las pruebas solo corren en el horario acordado. Fuera de él, no se manda nada.",
        [("click", "header .actions form button")],
        chapter=("Allowed hours", "Horario"),
        hold=3.8,
    ),
    Beat(
        "The emergency stop ends every test at once.",
        "La parada de emergencia frena todas las pruebas de una vez.",
        [("goto", f"{ORG}/testing/"), ("click", "header .actions button")],
        chapter=("Emergency stop", "Parada de emergencia"),
    ),
    Beat(
        "Nothing is sent until you resume.",
        "No se manda nada hasta que reanudes.",
        [("point", "section.status-card"), ("click", "header .actions button")],
        hold=2.6,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("testing", BEATS, setup=SETUP))
