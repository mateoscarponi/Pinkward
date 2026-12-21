"""Video: prove it is fixed (a retest closes a problem only when it proves the fix).

Record it inside the training testing window, 08:00-18:00 UTC. The retest connects to
192.0.2.30, a documentation address that never answers, so the problem is verified fixed.
"""

from _shared import ORG, Beat, finding_url, record, remember

SETUP, OPEN_RDP = remember(
    "rdp", lambda page, base: finding_url(page, base, "Remote Desktop (RDP)", "192.0.2.30:3389")
)
RETEST = "header .actions form button"

BEATS = [
    Beat(
        "Your systems person reported Remote Desktop as fixed. Nothing has proven it yet.",
        "Tu técnico informó que arregló el Escritorio remoto. Nada lo probó todavía.",
        [OPEN_RDP, ("point", "header.page-head")],
        chapter=("A fix to prove", "Un arreglo para probar"),
        poster=True,
    ),
    Beat(
        "Its ticket was closed as done. A retest decides if that is true.",
        "Su ticket se cerró como hecho. Un nuevo control decide si es cierto.",
        [("point", "section#tickets")],
    ),
    Beat(
        "Retest this finding checks that one service again, within your signed rules.",
        "Retest this finding vuelve a probar solo ese servicio, dentro de tus reglas firmadas.",
        [("point", RETEST)],
        chapter=("Retest", "Nuevo control"),
        hold=3.8,
    ),
    Beat(
        "No answer: it is Verified fixed. The date, level and port are saved.",
        "No respondió: queda Verified fixed. Se guardan la fecha, el nivel y el puerto.",
        [("click", RETEST), ("point", ".message-success >> nth=1")],
        chapter=("Verified fixed", "Verified fixed"),
        hold=5.0,
    ),
    Beat(
        "The problem moves to Resolved, and its deadline closes.",
        "El problema pasa a Resolved, y su plazo se cierra.",
        [("point", "header.page-head")],
    ),
    Beat(
        "Resolved problems keep their proof, for your report and your auditors.",
        "Los problemas resueltos guardan su prueba, para tu informe y tus auditores.",
        [
            ("goto", f"{ORG}/findings/?status=resolved"),
            ("point", "tbody tr:has-text('192.0.2.30:3389')"),
        ],
    ),
    Beat(
        "Had it answered, the reported fix would have gone back to open.",
        "Si hubiera respondido, el arreglo informado habría vuelto a abierto.",
        [("clear", None)],
        hold=3.6,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("proof", BEATS, setup=SETUP))
