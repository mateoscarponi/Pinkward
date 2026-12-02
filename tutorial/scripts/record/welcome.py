"""Video 1: meet Breakwater (organizations, overview, sidebar, "Act as")."""

from _shared import Beat, record

BEATS = [
    Beat(
        "This is Breakwater on your own computer, with two practice organizations.",
        "Este es Breakwater en tu propia computadora, con dos organizaciones de práctica.",
        [("goto", "/orgs/"), ("point", "a.tile >> nth=1")],
        chapter=("Organizations", "Organizaciones"),
    ),
    Beat(
        "Saltmarsh Logistics is a fictional company. Its addresses exist only in examples.",
        "Saltmarsh Logistics es una empresa ficticia. Sus direcciones solo existen en ejemplos.",
        [("click", "a.tile >> nth=1")],
        poster=True,
    ),
    Beat(
        "The sidebar is the map: what is exposed, testing, what to do, and reports.",
        "La barra lateral es el mapa: qué está expuesto, pruebas, qué hacer y reportes.",
        [("point", "nav.sidebar")],
        chapter=("The overview", "El resumen"),
    ),
    Beat(
        "Five numbers: open findings, overdue, the security score, services and verified scopes.",
        "Cinco números: hallazgos abiertos, vencidos, el puntaje, servicios y scopes verificados.",
        [("point", "ul.cards")],
    ),
    Beat(
        "Fix first lists the five most urgent problems, in the recommended order.",
        "Fix first muestra los cinco problemas más urgentes, en el orden recomendado.",
        [("point", "main .table-wrap >> nth=0")],
    ),
    Beat(
        "Some steps need a second person. Locally, this button switches administrator.",
        "Algunos pasos necesitan una segunda persona. Localmente, este botón cambia de administrador.",
        [("click", "form.local-switch button")],
        chapter=("Two administrators", "Dos administradores"),
    ),
    Beat(
        "Now you are Second admin. Switch back the same way.",
        "Ahora sos Second admin. Volvé de la misma forma.",
        [("click", "form.local-switch button")],
        hold=2.6,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("welcome", BEATS))
