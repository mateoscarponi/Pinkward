"""Video: safe tests (levels, signed rules, a live test, the emergency stop).

Record it inside the training testing window (``preview_server.py --any-hour``):
outside it, the test is refused.
The test only touches documentation addresses (192.0.2.0/24), which never answer, and the video
ends it with the emergency stop.
"""

from _shared import ORG, Beat, record, remember, scope_url

SETUP, OPEN_RULES = remember(
    "rules", lambda page, base: scope_url(page, base, "192.0.2.0/24", "testing")
)

BEATS = [
    Beat(
        "Safe tests try your own systems the way an attacker would, without harming them.",
        "Las pruebas seguras revisan tus sistemas como lo haría un atacante, sin dañarlos.",
        [("goto", f"{ORG}/testing/"), ("point", "header.page-head")],
        chapter=("Safe tests", "Pruebas seguras"),
        poster=True,
    ),
    Beat(
        "Each network shows the level you signed and the level allowed right now.",
        "Cada red muestra el nivel que firmaste y el nivel permitido ahora.",
        [("point", "main .table-wrap >> nth=0")],
    ),
    Beat(
        "Four levels: from 0, which reads and visits your sites, to 3, which tries one login.",
        "Cuatro niveles: desde 0, que lee y visita tus sitios, hasta 3, que prueba un ingreso.",
        [("click", "details.explain summary"), ("point", "details.explain table")],
        chapter=("Four levels", "Cuatro niveles"),
        hold=5.0,
    ),
    Beat(
        "The rules of each network say how far, when, how fast, and who to call.",
        "Las reglas de cada red dicen hasta dónde, cuándo, qué tan rápido y a quién llamar.",
        [OPEN_RULES, ("point", "form.card")],
        chapter=("Signed rules", "Reglas firmadas"),
    ),
    Beat(
        "These rules are in force: level 2, and only inside these hours.",
        "Estas reglas están vigentes: nivel 2, y solo dentro de este horario.",
        [("point", "section.card:has-text('In force')")],
    ),
    Beat(
        "Changing anything means signing again. Level 3 also needs a second administrator.",
        "Cambiar algo obliga a firmar de nuevo. El nivel 3 además necesita otro administrador.",
        [("point", "form.card button:has-text('Sign')")],
    ),
    Beat(
        "Run a test. It checks the addresses you already know, at the signed pace.",
        "Corré una prueba. Revisa las direcciones que ya conocés, al ritmo firmado.",
        [("top", None), ("click", "header .actions form button")],
        chapter=("A live test", "Una prueba en vivo"),
    ),
    Beat(
        "Four numbers: checks sent, refused by the guard, open services and problems.",
        "Cuatro números: controles enviados, frenados por la guardia, servicios abiertos y problemas.",
        [("point", "ul.cards")],
    ),
    Beat(
        "Every check is logged. The guard refuses delicate equipment before sending anything.",
        "Cada control queda anotado. La guardia frena los equipos delicados antes de mandar nada.",
        [("point", "tbody tr:has-text('Denied') >> nth=0")],
        hold=5.0,
    ),
    Beat(
        "Something looks wrong? The emergency stop ends every test at once.",
        "¿Algo anda mal? La parada de emergencia termina todas las pruebas de una vez.",
        [("goto", f"{ORG}/testing/"), ("click", "header .actions button")],
        chapter=("Emergency stop", "Parada de emergencia"),
    ),
    Beat(
        "Stopped: nothing is sent until an administrator resumes.",
        "Frenado: no sale nada hasta que un administrador reanude.",
        [("point", "section.status-card")],
    ),
    Beat(
        "Resume testing when it is safe again.",
        "Reanudá las pruebas cuando vuelva a ser seguro.",
        [("click", "header .actions button")],
        hold=3.0,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("testing", BEATS, setup=SETUP))
