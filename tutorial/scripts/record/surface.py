"""Video 3: see what attackers see (attack surface and services)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "The attack surface: everything found from your verified domain, from public records only.",
        "La superficie de ataque: todo lo encontrado desde tu dominio verificado, solo con registros públicos.",
        [("goto", f"{ORG}/inventory/surface/"), ("point", "header.page-head")],
        chapter=("Attack surface", "Superficie"),
        poster=True,
    ),
    Beat(
        "Confirmed names: host names from certificate logs, mail servers and their addresses.",
        "Nombres confirmados: de los registros de certificados, servidores de correo y sus direcciones.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4,
    ),
    Beat(
        "Names outside your scopes wait as candidates. They are never tested.",
        "Los nombres fuera de tus scopes esperan como candidatos. Nunca se prueban.",
        [("scroll", "text=To verify"), ("point", "main .table-wrap >> nth=1")],
        chapter=("Candidates", "Candidatos"),
    ),
    Beat(
        "Discovery runs when a domain is verified and every week, or now with this button.",
        "El descubrimiento corre al verificar un dominio y cada semana, o ahora con este botón.",
        [("top", ""), ("point", "header .actions")],
    ),
    Beat(
        "Services lists what the internet can reach: address, port and kind of service.",
        "Services lista lo que internet puede alcanzar: dirección, puerto y tipo de servicio.",
        [("goto", f"{ORG}/inventory/assets/"), ("point", "main .table-wrap")],
        chapter=("Services", "Servicios"),
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("surface", BEATS))
