"""Video: meet Pinkward (the organizations, the practice company, the menu, Fix these first)."""

from _shared import Beat, record

SALTMARSH = "a.tile:has-text('Saltmarsh')"

BEATS = [
    Beat(
        "Pinkward finds what your company left open on the internet, and helps you close it.",
        "Pinkward encuentra lo que tu empresa dejó abierto en internet, y te ayuda a cerrarlo.",
        [("goto", "/orgs/"), ("point", "header.page-head")],
        chapter=("Meet Pinkward", "Conocé Pinkward"),
        hold=4.8,
    ),
    Beat(
        "The first page lists the organizations you look after. Two are for practice.",
        "La primera página lista las organizaciones que cuidás. Dos son de práctica.",
        [("point", "ul.org-list")],
    ),
    Beat(
        "New here? This card opens a five-minute tour of the tutorial.",
        "¿Recién llegás? Esta tarjeta abre un tour de cinco minutos del tutorial.",
        [("point", "aside.tour-card")],
    ),
    Beat(
        "The Tutorial button is on every page. It opens the lesson for that screen.",
        "El botón Tutorial está en cada página. Abre la lección de esa pantalla.",
        [("point", "a.tutorial-link")],
    ),
    Beat(
        "Saltmarsh Logistics is made up. It answers from recordings, so nothing real is touched.",
        "Saltmarsh Logistics es inventada. Responde con grabaciones: no se toca nada real.",
        [("click", SALTMARSH), ("point", "header.page-head")],
        chapter=("A practice company", "Una empresa de práctica"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "The menu on the left has one screen per task, in the order you work.",
        "El menú de la izquierda tiene una pantalla por tarea, en el orden en que trabajás.",
        [("point", "nav.sidebar")],
        chapter=("Find your way", "Cómo moverte"),
        hold=4.8,
    ),
    Beat(
        "Home shows your week at a glance, in five numbers.",
        "La pantalla Home muestra tu semana de un vistazo, en cinco números.",
        [("point", "ul.cards")],
    ),
    Beat(
        "Fix these first: the most urgent problems, each with a plan in plain words.",
        "Fix these first: los problemas más urgentes, cada uno con un plan en palabras simples.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "Some decisions need two people. This button lets you act as the second administrator.",
        "Algunas decisiones necesitan a dos personas. Este botón te deja actuar como el otro administrador.",
        [("point", "form.local-switch >> nth=0")],
        hold=4.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("welcome", BEATS))
