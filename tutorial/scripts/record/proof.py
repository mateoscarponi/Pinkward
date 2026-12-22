"""Video: prove it is fixed (a retest closes a problem only when it proves the fix).

Record it inside the training testing window (``preview_server.py --any-hour``). With practice
data the retest opens no connection: it replays the scenario's recorded answer (the port of
192.0.2.30 is closed), and the page says "Verified fixed (practice)". The video in the repository
was recorded before that label existed. It needs a database where nobody retested that problem yet.
"""

from _shared import ORG, Beat, chain, finding_url, record, remember

FIND_RDP, OPEN_RDP = remember(
    "rdp", lambda page, base: finding_url(page, base, "Remote Desktop (RDP)", "192.0.2.30:3389")
)


def _report_as_fixed(page, base):
    """Off camera: the systems person says that it is fixed."""
    OPEN_RDP[1](page, base)
    form = page.locator("aside form.card").first
    form.locator("select").first.select_option(label="Report as fixed")
    form.locator("textarea").first.fill("Closed the port on the firewall.")
    form.locator("button[type=submit]").first.click()
    page.wait_for_load_state("networkidle")


SETUP = chain(FIND_RDP, _report_as_fixed)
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
        "Its ticket stays open meanwhile. A retest decides if the fix is real.",
        "Su ticket sigue abierto mientras tanto. Un nuevo control decide si el arreglo es real.",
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
        "The port is closed: it is Verified fixed. The date, level and port are saved.",
        "El puerto está cerrado: queda Verified fixed. Se guardan la fecha, el nivel y el puerto.",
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
