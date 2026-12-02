"""Video 10: prove it's fixed (retest). Record it during the training window, 08:00-18:00 UTC."""

from _shared import Beat, finding_url, record, remember

SETUP, OPEN_RDP = remember(
    "rdp", lambda page, base: finding_url(page, base, "Remote Desktop (RDP)")
)

BEATS = [
    Beat(
        "IT says Remote Desktop is no longer reachable from the internet. Prove it.",
        "IT dice que el Escritorio remoto ya no es accesible desde internet. Demostralo.",
        [OPEN_RDP, ("point", "header.page-head")],
        chapter=("The finding", "El hallazgo"),
        poster=True,
    ),
    Beat(
        "Retest connects to that one service, through the egress guard, at the allowed level.",
        "El retest se conecta solo a ese servicio, a través del egress guard, al nivel permitido.",
        [("point", "header .actions form button")],
        hold=3.6,
    ),
    Beat(
        "The port no longer answers: Verified fixed, with the date, the level and the evidence.",
        "El puerto ya no responde: Verified fixed, con la fecha, el nivel y la evidencia.",
        [("click", "header .actions form button"), ("point", ".message-success")],
        hold=4.4,
        chapter=("Verified fixed", "Verificado"),
    ),
    Beat(
        "The finding is resolved, and the chains it was part of stop raising other findings.",
        "El hallazgo queda resuelto, y las cadenas de las que era parte dejan de subir a otros.",
        [("point", "header.page-head")],
        hold=3.4,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("proof", BEATS, setup=SETUP))
