"""Video 7: fix it, on time (list, plan, deadlines, risk acceptance, targets)."""

from _shared import ORG, URLS, Beat, act_as, finding_url, record, remember

SETUP_VPN, OPEN_VPN = remember(
    "vpn", lambda page, base: finding_url(page, base, "VPN or remote-access gateway")
)
SETUP_POP, OPEN_POP = remember(
    "pop3", lambda page, base: finding_url(page, base, "Mail access without encryption")
)


def setup(page, base):
    SETUP_VPN(page, base)
    SETUP_POP(page, base)
    # A request left by an earlier take is withdrawn, so the video always starts from scratch.
    page.goto(URLS["pop3"])
    for name in ("Local admin", "Second admin"):
        act_as(page, name)
        withdraw = page.get_by_role("button", name="Withdraw the request")
        if withdraw.count():
            withdraw.click()
            page.wait_for_load_state()
    act_as(page, "Local admin")


def as_second(page, base):
    act_as(page, "Second admin")


BEATS = [
    Beat(
        "Findings is your to-do list. Start with the overdue ones.",
        "Findings es tu lista de tareas. Empezá por los vencidos.",
        [("goto", f"{ORG}/findings/"), ("click", "nav.filter-bar a >> nth=1")],
        chapter=("The list", "La lista"),
        poster=True,
    ),
    Beat(
        "Each finding comes with a step-by-step plan. The first step always closes the opening.",
        "Cada hallazgo trae un plan paso a paso. El primer paso siempre cierra lo que quedó abierto.",
        [OPEN_VPN, ("point", "ol.steps")],
        hold=3.8,
        chapter=("The plan", "El plan"),
    ),
    Beat(
        "Report as fixed: Breakwater checks it again before closing it.",
        "Report as fixed: Breakwater lo vuelve a revisar antes de cerrarlo.",
        [("scroll", "aside"), ("point", "aside form.card")],
    ),
    Beat(
        "The deadline: the day it was first seen, plus the days its priority allows.",
        "El plazo: el día en que se vio por primera vez, más los días que da su prioridad.",
        [("point", "#deadline-title")],
        chapter=("Deadlines", "Plazos"),
    ),
    Beat(
        "Can't fix it yet? Ask to accept the risk, with a reason and an end date.",
        "¿Todavía no se puede arreglar? Pedí aceptar el riesgo, con un motivo y una fecha de fin.",
        [
            OPEN_POP,
            ("scroll", "#acceptance-title"),
            ("type", ("#id_reason", "Old mail clients need POP3 until the January migration.")),
            ("fill", ("#id_expires_on", "2027-01-31")),
            ("click", "button:has-text('Ask to accept the risk')"),
        ],
        chapter=("Accepting a risk", "Aceptar un riesgo"),
    ),
    Beat(
        "Nobody approves their own request. The second administrator decides.",
        "Nadie aprueba su propio pedido. Decide el segundo administrador.",
        [
            ("click", "form.local-switch button"),
            ("scroll", "#acceptance-title"),
            ("click", "button[value='approve']"),
        ],
        hold=3.6,
    ),
    Beat(
        "Days to fix: 3, 14 and 60 by default. You can change them.",
        "Días para arreglar: 3, 14 y 60 por defecto. Los podés cambiar.",
        [("goto", f"{ORG}/findings/targets"), ("point", "form.card")],
        chapter=("Days to fix", "Días para arreglar"),
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("fix", BEATS, setup=setup))
