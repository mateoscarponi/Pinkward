"""Video: security settings (the score, one table per name, what fails first, the daily run).

The script points at "Run checks now" without pressing it.
"""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Security settings checks the public settings that protect your mail, website and domain.",
        "Security settings revisa los ajustes públicos que protegen tu correo, tu web y tu dominio.",
        [("goto", f"{ORG}/posture/"), ("point", "header.page-head")],
        chapter=("Every setting, checked", "Cada ajuste, revisado"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "The score is the share of checks that pass. A warning counts half.",
        "El puntaje es la parte de controles que pasan. Una advertencia cuenta la mitad.",
        [("point", "ul.cards")],
        hold=4.6,
    ),
    Beat(
        "One table per name: what was checked, the result, what it means and what to do.",
        "Una tabla por nombre: qué se revisó, el resultado, qué significa y qué hacer.",
        [("point", "main .table-wrap >> nth=0")],
        chapter=("Reading a check", "Leer un control"),
        hold=4.8,
    ),
    Beat(
        "Like this one: fake mail in your name still arrives. The fix is in plain words.",
        "Como este: el correo falso a tu nombre todavía llega. El arreglo está en palabras simples.",
        [("point", "main .table-wrap >> nth=0 >> tbody tr >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "Start with what fails, like a certificate about to expire. Then the warnings.",
        "Empezá por lo que falla, como un certificado por vencer. Después, las advertencias.",
        [("scroll", "main tr:has(.badge-fail)"), ("point", "main tr:has(.badge-fail)")],
        hold=4.8,
    ),
    Beat(
        "It checks again every day. Changed something? Run checks now.",
        "Vuelve a revisar todos los días. ¿Cambiaste algo? Run checks now.",
        [("top", None), ("point", "header.page-head .actions button")],
        chapter=("Every day", "Todos los días"),
    ),
    Beat(
        "It only reads what your domain already shows to everyone.",
        "Solo lee lo que tu dominio ya le muestra a todos.",
        [("clear", None)],
        hold=3.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("posture", BEATS))
