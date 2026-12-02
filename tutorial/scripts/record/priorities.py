"""Video 6: understand what matters (points per input, KEV, EPSS, chains)."""

from _shared import Beat, finding_url, record, remember

SETUP, OPEN_VPN = remember(
    "vpn", lambda page, base: finding_url(page, base, "VPN or remote-access gateway")
)

BEATS = [
    Beat(
        "Every finding says why it stands where it does. This VPN gateway is number 2.",
        "Cada hallazgo dice por qué está donde está. Este gateway VPN es el número 2.",
        [OPEN_VPN, ("scroll", "text=Why it stands here"), ("point", "p.small-lead")],
        chapter=("Its place", "Su lugar"),
        poster=True,
    ),
    Beat(
        "Four inputs add up to a score out of 7: exploitation, exposure, automation and human impact.",
        "Cuatro datos suman un puntaje sobre 7: explotación, exposición, automatización e impacto humano.",
        [("point", "table.breakdown")],
        hold=4.4,
        chapter=("Points per input", "Puntos por dato"),
    ),
    Beat(
        "Its flaw is in CISA's catalog of exploited flaws, KEV: two more points.",
        "Su falla está en el catálogo de fallas explotadas de CISA, KEV: dos puntos más.",
        [("point", "table.breakdown tbody tr >> nth=0")],
    ),
    Beat(
        "EPSS, the chance of exploitation, only orders findings with the same priority.",
        "EPSS, la probabilidad de explotación, solo ordena hallazgos de la misma prioridad.",
        [("point", ".table-wrap:has(table.breakdown) + p")],
    ),
    Beat(
        "An admin panel on the same host makes a chain: together they are worse.",
        "Un panel de administración en el mismo host forma una cadena: juntos son peores.",
        [("point", "ul.chains")],
        hold=4,
        chapter=("Exposure chain", "Cadena de exposición"),
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("priorities", BEATS, setup=SETUP))
