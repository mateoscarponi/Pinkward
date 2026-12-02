"""Video 4: check the basics (posture)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Posture checks the basics every company needs, reading only what your domain publishes.",
        "La postura revisa lo básico que toda empresa necesita, leyendo solo lo que tu dominio publica.",
        [("goto", f"{ORG}/posture/"), ("point", "header.page-head")],
        chapter=("Posture", "Postura"),
        poster=True,
    ),
    Beat(
        "The score is the share of checks passed. Warnings count half.",
        "El puntaje es la proporción de chequeos aprobados. Las advertencias cuentan la mitad.",
        [("point", "ul.cards")],
    ),
    Beat(
        "Each row says what was checked, the result, what it means and the first fix.",
        "Cada fila dice qué se revisó, el resultado, qué significa y el primer arreglo.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4.2,
        chapter=("Reading a check", "Leer un chequeo"),
    ),
    Beat(
        "Mail: SPF, DKIM, DMARC and MTA-STS. Web: TLS, headers and security.txt.",
        "Correo: SPF, DKIM, DMARC y MTA-STS. Web: TLS, cabeceras y security.txt.",
        [("scroll", "text=vpn.example.com >> nth=0")],
        hold=3.6,
    ),
    Beat(
        "Checks run every day. Run them now after you change a setting.",
        "Los chequeos corren todos los días. Correlos ahora después de cambiar algo.",
        [("top", ""), ("click", "header .actions button")],
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("posture", BEATS))
