"""Video 3: see what attackers see (attack surface and services)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Attack surface: everything of yours the internet can see, found in public records.",
        "Superficie de ataque: todo lo tuyo que se ve desde internet, encontrado en registros públicos.",
        [("goto", f"{ORG}/inventory/surface/"), ("point", "header.page-head")],
        chapter=("Attack surface", "Superficie"),
        poster=True,
    ),
    Beat(
        "Confirmed: names inside your proven scopes, with their addresses.",
        "Confirmados: nombres dentro de tus scopes probados, con sus direcciones.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4,
    ),
    Beat(
        "Names outside your scopes wait here as candidates. They are never tested.",
        "Los nombres fuera de tus scopes esperan acá como candidatos. Nunca se prueban.",
        [("scroll", "text=To verify"), ("point", "main .table-wrap >> nth=1")],
        chapter=("Candidates", "Candidatos"),
    ),
    Beat(
        "The search runs by itself every week. This button runs it now.",
        "La búsqueda corre sola cada semana. Este botón la corre ahora.",
        [("top", ""), ("point", "header .actions")],
    ),
    Beat(
        "Services: every door open to the internet, with its address and port.",
        "Services: cada puerta abierta a internet, con su dirección y puerto.",
        [("goto", f"{ORG}/inventory/assets/"), ("point", "main .table-wrap")],
        chapter=("Services", "Servicios"),
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("surface", BEATS))
