"""Video: look-alike domains (the list, one look-alike up close, who can take it down).

The practice company answers the takedown contacts from recordings. The script only points at
"Use", which would start a notice: the notices video shows that part.
"""

from _shared import ORG, Beat, record

ROW = "main .table-wrap >> nth=0 >> tbody tr >> nth=0"

BEATS = [
    Beat(
        "Pinkward finds domains made to look like yours, before someone uses them to fool people.",
        "Pinkward encuentra dominios hechos para parecerse al tuyo, antes de que los usen para engañar.",
        [("goto", f"{ORG}/lookalikes/"), ("point", "header.page-head")],
        chapter=("Names that imitate yours", "Nombres que imitan el tuyo"),
        poster=True,
        hold=5.0,
    ),
    Beat(
        "It finds them in public records. It never visits them or sends them anything.",
        "Los encuentra en registros públicos. Nunca los visita ni les manda nada.",
        [("click", "details.explain summary"), ("point", "details.explain")],
        hold=4.8,
    ),
    Beat(
        "Each one says how it imitates you: here, a 1 in place of an l.",
        "Cada uno dice cómo te imita: acá, un 1 en lugar de una l.",
        [("click", "details.explain summary"), ("point", ROW)],
        hold=4.8,
    ),
    Beat(
        "And what it already has. Mail servers and a new certificate make it urgent.",
        "Y qué tiene ya. Servidores de correo y un certificado nuevo lo vuelven urgente.",
        [("point", f"{ROW} >> td >> nth=2")],
        hold=4.8,
    ),
    Beat(
        "Four tabs: Needs attention, Watching, Yours or harmless, and Gone.",
        "Cuatro pestañas: Needs attention, Watching, Yours or harmless y Gone.",
        [("point", "nav.segmented")],
    ),
    Beat(
        "Check now looks again at once. It also runs by itself every week.",
        "Check now vuelve a buscar en el momento. También corre sola cada semana.",
        [("point", "header.page-head .actions button")],
    ),
    Beat(
        "Its page explains the trick in plain words.",
        "Su página explica el truco en palabras simples.",
        [("click", "a.row-link >> nth=0"), ("point", "section.card >> nth=0")],
        chapter=("One up close", "Uno de cerca"),
    ),
    Beat(
        "What it has: a web address, mail servers, and a certificate from this week.",
        "Qué tiene: una dirección web, servidores de correo y un certificado de esta semana.",
        [("point", "section.card >> nth=1")],
        hold=4.8,
    ),
    Beat(
        "Did your company register it? Press It's ours, and it stops being watched.",
        "¿Lo registró tu empresa? Tocá It's ours, y deja de vigilarse.",
        [("point", "section.card:has-text('Is it yours?')")],
    ),
    Beat(
        "Harmless? Write why. It comes back if it gets ready to fool people.",
        "¿Es inofensivo? Escribí por qué. Vuelve si se prepara para engañar.",
        [("point", "section.card:has-text('Is it harmless?')")],
    ),
    Beat(
        "Prepare a takedown request finds who can suspend it: the seller and the host.",
        "Prepare a takedown request busca quién puede suspenderlo: quien lo vendió y quien lo aloja.",
        [("click", "header.page-head .actions a.button"), ("point", "main .table-wrap")],
        chapter=("Ask for a takedown", "Pedí que lo den de baja"),
        hold=5.0,
    ),
    Beat(
        "Pick a contact. A second administrator approves it, and someone sends it by hand.",
        "Elegí un contacto. Otro administrador lo aprueba, y alguien lo envía a mano.",
        [("point", "main .table-wrap a.button >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "Never open a look-alike to check it. Pinkward never does.",
        "Nunca abras un dominio parecido para revisarlo. Pinkward nunca lo hace.",
        [("clear", None)],
        hold=3.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("lookalikes", BEATS))
