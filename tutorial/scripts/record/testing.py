"""Video 9: test it safely (levels, rules of engagement, window, emergency stop)."""

from _shared import ORG, Beat, record, remember, scope_url

SETUP, OPEN_RULES = remember(
    "rules", lambda page, base: scope_url(page, base, "192.0.2.0/24", "testing")
)

BEATS = [
    Beat(
        "Active testing: each scope starts passive and needs signed rules to go further.",
        "Pruebas activas: cada scope empieza pasivo y necesita reglas firmadas para ir más allá.",
        [("goto", f"{ORG}/testing/"), ("point", "main .table-wrap >> nth=0")],
        chapter=("Levels", "Niveles"),
        poster=True,
    ),
    Beat(
        "Four levels, from passive to one login attempt with a credential you supply.",
        "Cuatro niveles, de pasivo a un intento de login con una credencial que das vos.",
        [("click", "details.explain summary"), ("point", "details.explain table")],
        hold=4.2,
    ),
    Beat(
        "Rules of engagement: level, window, rate and who can stop the tests.",
        "Reglas de enfrentamiento: nivel, ventana, ritmo y quién puede frenar las pruebas.",
        [OPEN_RULES, ("point", "aside .card")],
        chapter=("Rules of engagement", "Reglas"),
        hold=3.6,
    ),
    Beat(
        "Changing anything signs the rules again. Level 3 also needs a second administrator.",
        "Cambiar algo vuelve a firmar las reglas. El nivel 3 además necesita un segundo administrador.",
        [("point", "form.card")],
    ),
    Beat(
        "Tests run only inside the signed window. Outside it, nothing is sent.",
        "Las pruebas corren solo dentro de la ventana firmada. Fuera de ella, no se manda nada.",
        [("click", "header .actions form button")],
        chapter=("The window", "La ventana"),
        hold=3.8,
    ),
    Beat(
        "The emergency stop ends every test at once.",
        "La parada de emergencia termina todas las pruebas de una vez.",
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
