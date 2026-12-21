"""Video: attack paths (the map, its filters, one chain chosen and explained)."""

from _shared import ORG, Beat, record

CHAIN = "a.node[data-key^='c-lapsed-vendor-access-on-remote-or-industrial-host']"

BEATS = [
    Beat(
        "Attack paths: a map of how your problems connect, and where to cut the path.",
        "Attack paths: un mapa de cómo se conectan tus problemas, y dónde cortar el camino.",
        [("goto", f"{ORG}/attack-paths/"), ("point", "header.page-head")],
        chapter=("How problems connect", "Cómo se conectan los problemas"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "Filter by urgency, by machine, or only problems that are part of a chain.",
        "Filtrá por urgencia, por máquina, o solo problemas que forman parte de una cadena.",
        [("point", "form.paths-filters")],
        hold=4.8,
    ),
    Beat(
        "Machines, their services, their problems, and the chains between them.",
        "Máquinas, sus servicios, sus problemas y las cadenas entre ellos.",
        [("scroll", "form.paths-filters"), ("point", ".paths-frame")],
        hold=4.8,
    ),
    Beat(
        "Each box takes the color of its most urgent problem.",
        "Cada caja toma el color de su problema más urgente.",
        [("point", CHAIN)],
    ),
    Beat(
        "Choose a box: its path lights up, and the panel explains it.",
        "Elegí una caja: su camino se ilumina, y el panel lo explica.",
        [("click", CHAIN), ("point", "#details")],
        chapter=("Choose a box", "Elegí una caja"),
        hold=4.8,
    ),
    Beat(
        "Alone, the old vendor access was Urgent. Next to the VPN, it is Immediate.",
        "Solo, el acceso vencido del proveedor era Urgent. Junto a la VPN, es Immediate.",
        [("point", "#details ul.paths-list")],
        hold=5.0,
    ),
    Beat(
        "Fix the problem at the center of the chain: one fix lowers several.",
        "Arreglá el problema del centro de la cadena: un solo arreglo baja varios.",
        [("clear", None)],
        hold=4.4,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("paths", BEATS))
