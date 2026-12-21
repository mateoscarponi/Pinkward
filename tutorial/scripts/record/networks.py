"""Video: find my networks (blocks that may be yours, Check and add, the whole-network check).

The training organization answers from recordings: "Check and add" reads recorded registry,
routing and reverse-DNS answers (networks/training.py), and the check of the whole network answers
from validation/training.py. That check needs the training testing window (08:00-18:00 UTC).
"""

from _shared import ORG, Beat, finding_url, record, remember, scope_url


def _block(page, base):
    page.goto(f"{base}{ORG}/networks/")
    return base + page.locator("main a", has_text="2001:db8:5a17").first.get_attribute("href")


def _setup(page, base):
    for step in (SETUP_BLOCK, SETUP_RULES, SETUP_UNLISTED):
        step(page, base)


SETUP_BLOCK, OPEN_BLOCK = remember("block", _block)
SETUP_RULES, OPEN_RULES = remember(
    "rules", lambda page, base: scope_url(page, base, "192.0.2.0/24", "testing")
)
SETUP_UNLISTED, OPEN_UNLISTED = remember(
    "unlisted",
    lambda page, base: finding_url(page, base, "Not in your inventory", "192.0.2.3:8080"),
)
SWEEP = "section.card:has-text('Check of the whole network')"

BEATS = [
    Beat(
        "Find my networks looks for blocks of internet addresses that may be yours.",
        "Find my networks busca bloques de direcciones de internet que pueden ser tuyos.",
        [("goto", f"{ORG}/networks/"), ("point", "header.page-head")],
        chapter=("Find my networks", "Encontrá tus redes"),
    ),
    Beat(
        "They come from your own addresses, in public records. Nothing is sent to them.",
        "Salen de tus propias direcciones, en registros públicos. No se les manda nada.",
        [("point", "main .table-wrap >> nth=0")],
        poster=True,
    ),
    Beat(
        "A block shared by many customers, like a hosting company's, is never added.",
        "Un bloque que comparten muchos clientes, como el de un hosting, nunca se agrega.",
        [("point", "tbody tr:has-text('Shared provider')")],
    ),
    Beat(
        "This one may be yours. Open it to check.",
        "Este puede ser tuyo. Abrilo para revisarlo.",
        [("point", "tbody tr:has-text('May be yours')")],
        hold=3.4,
    ),
    Beat(
        "Public records show who registered it and who carries it.",
        "Los registros públicos muestran quién lo registró y quién lo transporta.",
        [OPEN_BLOCK, ("point", "section.card >> nth=0")],
        chapter=("Is it yours?", "¿Es tuyo?"),
    ),
    Beat(
        "Check and add proves it only if four things hold right now.",
        "Check and add lo prueba solo si se cumplen cuatro cosas ahora mismo.",
        [("point", "section.card:has-text('Is it yours?')")],
    ),
    Beat(
        "Press Check and add. In a practice organization, the answers are recorded.",
        "Tocá Check and add. En una organización de práctica, las respuestas están grabadas.",
        [("click", "header .actions button")],
        chapter=("Check and add", "Check and add"),
        hold=3.6,
    ),
    Beat(
        "All four hold: small enough, not shared, registered to you, names lead home.",
        "Se cumplen las cuatro: bastante chico, no compartido, a tu nombre y nombres propios.",
        [("point", "ol.steps")],
        hold=5.2,
    ),
    Beat(
        "Its addresses point back to your own verified domains. Nobody else can do that.",
        "Sus direcciones apuntan a tus propios dominios verificados. Nadie más puede hacer eso.",
        [("point", "main table")],
    ),
    Beat(
        "Now it is a verified network. Sign its rules before any test.",
        "Ahora es una red verificada. Firmá sus reglas antes de cualquier prueba.",
        [("point", "aside section.card")],
    ),
    Beat(
        "Inside a verified network, Pinkward also looks for services nobody listed.",
        "Dentro de una red verificada, Pinkward también busca servicios que nadie anotó.",
        [OPEN_RULES, ("scroll", SWEEP), ("point", SWEEP)],
        chapter=("Check the whole network", "Revisá la red completa"),
    ),
    Beat(
        "It knocks gently on a few addresses at a time, only inside your signed hours.",
        "Golpea suave de a pocas direcciones por vez, solo dentro de tu horario firmado.",
        [("point", f"{SWEEP} p.muted")],
    ),
    Beat(
        "Each run continues where the last one stopped.",
        "Cada vuelta sigue donde terminó la anterior.",
        [("click", f"{SWEEP} button"), ("point", "ul.cards")],
        hold=4.0,
    ),
    Beat(
        "An earlier run found a build server that nobody had listed.",
        "Una vuelta anterior encontró un servidor que nadie había anotado.",
        [OPEN_UNLISTED, ("point", "section.change-card")],
        chapter=("Not in your inventory", "No está en tu inventario"),
    ),
    Beat(
        "Find its owner. Then turn it off, or add it to your inventory.",
        "Buscá a su dueño. Después apagalo, o sumalo a tu inventario.",
        [("point", "ol.steps")],
        hold=5.0,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("networks", BEATS, setup=_setup))
