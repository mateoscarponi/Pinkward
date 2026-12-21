"""Video: why one problem comes first (its place, the four questions, the chains)."""

from _shared import Beat, finding_url, record, remember

SETUP, OPEN_VPN = remember(
    "vpn", lambda page, base: finding_url(page, base, "VPN or remote-access gateway")
)

BEATS = [
    Beat(
        "Every problem explains its place in the list. This one is number 1.",
        "Cada problema explica su lugar en la lista. Este es el número 1.",
        [OPEN_VPN, ("scroll", "text=Why it has this urgency"), ("point", "p.small-lead")],
        chapter=("Its place", "Su lugar"),
        poster=True,
        hold=4.6,
    ),
    Beat(
        "Four questions add points, up to 7. More points, sooner to fix.",
        "Cuatro preguntas suman puntos, hasta 7. Más puntos, más urgente.",
        [("point", "table.breakdown")],
        chapter=("Four questions", "Cuatro preguntas"),
        hold=4.6,
    ),
    Beat(
        "Attackers already use its flaw: that alone adds 2 points.",
        "Los atacantes ya usan su falla: eso solo suma 2 puntos.",
        [("point", "table.breakdown tbody tr >> nth=0")],
    ),
    Beat(
        "Open, easy to automate, high human impact: 7 of 7 points. Immediate.",
        "Abierto, fácil de automatizar, alto impacto humano: 7 de 7 puntos. Immediate.",
        [("point", "table.breakdown tr:has-text('Score')")],
        hold=4.8,
    ),
    Beat(
        "The chance of attack adds no points. It only sorts problems of equal priority.",
        "La probabilidad de ataque no suma puntos. Solo ordena problemas de igual prioridad.",
        [("point", ".table-wrap:has(table.breakdown) + p")],
        hold=4.8,
    ),
    Beat(
        "Ransomware groups use this same flaw, and that makes it worse. That is a chain.",
        "Grupos de ransomware usan esta misma falla, y eso la empeora. Eso es una cadena.",
        [("point", "ul.chains li >> nth=0")],
        chapter=("Problems that feed each other", "Problemas que se potencian"),
        hold=4.8,
    ),
    Beat(
        "So does a vendor access that should have ended.",
        "También un acceso de proveedor que ya tendría que haber terminado.",
        [("point", "ul.chains li >> nth=1")],
    ),
    Beat(
        "A chain only raises a priority, never lowers it. Two public lists update it daily.",
        "Una cadena solo sube una prioridad, nunca la baja. Dos listas públicas la actualizan cada día.",
        [("clear", None)],
        hold=4.6,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("priorities", BEATS, setup=SETUP))
