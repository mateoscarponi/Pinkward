"""Video 10: prove it's fixed (retest). Record it during the training window, 08:00-18:00 UTC."""

from _shared import Beat, finding_url, record, remember

SETUP, OPEN_RDP = remember(
    "rdp", lambda page, base: finding_url(page, base, "Remote Desktop (RDP)")
)

BEATS = [
    Beat(
        "IT says Remote Desktop is closed now. Prove it.",
        "IT dice que el Escritorio remoto ya está cerrado. Demostralo.",
        [OPEN_RDP, ("point", "header.page-head")],
        chapter=("The finding", "El hallazgo"),
        poster=True,
    ),
    Beat(
        "Retest checks that one service again, within your signed rules.",
        "El retest vuelve a probar solo ese servicio, dentro de tus reglas firmadas.",
        [("point", "header .actions form button")],
        hold=3.6,
    ),
    Beat(
        "No answer: it's Verified fixed, and the proof is saved.",
        "No responde: queda Verified fixed y la prueba se guarda.",
        [("click", "header .actions form button"), ("point", ".message-success")],
        hold=4.4,
        chapter=("Verified fixed", "Verificado"),
    ),
    Beat(
        "It's closed, and the problems it made worse go back down.",
        "Queda cerrado, y los problemas que empeoraba vuelven a bajar.",
        [("point", "header.page-head")],
        hold=3.4,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("proof", BEATS, setup=SETUP))
