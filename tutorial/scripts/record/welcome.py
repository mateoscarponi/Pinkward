"""Video 1: meet Breakwater (organizations, overview, sidebar, "Act as")."""

from _shared import Beat, record

BEATS = [
    Beat(
        "Breakwater runs on your computer. It comes with two practice organizations.",
        "Breakwater corre en tu computadora. Trae dos organizaciones de práctica.",
        [("goto", "/orgs/"), ("point", "a.tile >> nth=1")],
        chapter=("Organizations", "Organizaciones"),
    ),
    Beat(
        "Saltmarsh Logistics is made up. Its addresses are examples, so nothing real is touched.",
        "Saltmarsh Logistics es inventada. Sus direcciones son de ejemplo: no se toca nada real.",
        [("click", "a.tile >> nth=1")],
        poster=True,
    ),
    Beat(
        "The menu on the left has every section: what's exposed, tests, to-dos and reports.",
        "El menú de la izquierda tiene todas las secciones: lo expuesto, pruebas, tareas y reportes.",
        [("point", "nav.sidebar")],
        chapter=("The overview", "El resumen"),
    ),
    Beat(
        "These five numbers tell you how you're doing at a glance.",
        "Estos cinco números te dicen cómo vas de un vistazo.",
        [("point", "ul.cards")],
    ),
    Beat(
        "Fix first: the five problems to fix first, in order.",
        "Fix first: los cinco problemas para arreglar primero, en orden.",
        [("point", "main .table-wrap >> nth=0")],
    ),
    Beat(
        "Some decisions need a second person. This button switches between the two admins.",
        "Algunas decisiones necesitan a una segunda persona. Este botón cambia entre los dos administradores.",
        [("click", "form.local-switch button")],
        chapter=("Two administrators", "Dos administradores"),
    ),
    Beat(
        "Now you are Second admin. Press it again to switch back.",
        "Ahora sos Second admin. Apretalo de nuevo para volver.",
        [("click", "form.local-switch button")],
        hold=2.6,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("welcome", BEATS))
