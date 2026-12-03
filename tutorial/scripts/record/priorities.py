"""Video 6: understand what matters (points per input, KEV, EPSS, chains)."""

from _shared import Beat, finding_url, record, remember

SETUP, OPEN_VPN = remember(
    "vpn", lambda page, base: finding_url(page, base, "VPN or remote-access gateway")
)

BEATS = [
    Beat(
        "Every finding explains its place in the list. This VPN gateway is number 2.",
        "Cada hallazgo explica su lugar en la lista. Este gateway VPN es el número 2.",
        [OPEN_VPN, ("scroll", "text=Why it stands here"), ("point", "p.small-lead")],
        chapter=("Its place", "Su lugar"),
        poster=True,
    ),
    Beat(
        "Four questions add points, up to 7. More points, sooner to fix.",
        "Cuatro preguntas suman puntos, hasta 7. Más puntos, más urgente.",
        [("point", "table.breakdown")],
        hold=4.4,
        chapter=("The points", "Los puntos"),
    ),
    Beat(
        "Attackers are using its flaw right now (the KEV list): 2 points.",
        "Los atacantes ya usan su falla (la lista KEV): 2 puntos.",
        [("point", "table.breakdown tbody tr >> nth=0")],
    ),
    Beat(
        "EPSS adds no points. It only sorts findings of the same priority.",
        "EPSS no suma puntos. Solo ordena hallazgos de la misma prioridad.",
        [("point", ".table-wrap:has(table.breakdown) + p")],
    ),
    Beat(
        "An admin panel on the same address makes it worse. That's an exposure chain.",
        "Un panel de administración en la misma dirección lo empeora. Eso es una cadena de exposición.",
        [("point", "ul.chains")],
        hold=4,
        chapter=("Exposure chain", "Cadena de exposición"),
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("priorities", BEATS, setup=SETUP))
