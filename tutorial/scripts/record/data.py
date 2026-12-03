"""Video 5: bring in what others already see (imports, Shodan, context)."""

from _shared import ORG, Beat, record, remember


def _redis(page, base):
    page.goto(f"{base}{ORG}/inventory/assets/")
    return base + page.locator("a.row-link", has_text="6379").first.get_attribute("href")


SETUP, OPEN_REDIS = remember("redis", _redis)

BEATS = [
    Beat(
        "Bring in a report or your own list. Anything outside your scopes is dropped.",
        "Traé un reporte o tu propia lista. Lo que esté fuera de tus scopes se descarta.",
        [("goto", f"{ORG}/inventory/imports/"), ("point", "form.card")],
        chapter=("Imports", "Importaciones"),
        poster=True,
    ),
    Beat(
        "Shodan has already scanned the internet. Asking it sends nothing to your systems.",
        "Shodan ya escaneó internet. Preguntarle no le manda nada a tus sistemas.",
        [("point", "section.search-card")],
        hold=4,
        chapter=("What the internet sees", "Lo que ve internet"),
    ),
    Beat(
        "It asks about one of your addresses at a time. Practice data uses saved answers.",
        "Pregunta por una de tus direcciones a la vez. Los datos de práctica usan respuestas guardadas.",
        [("click", "section.search-card button")],
    ),
    Beat(
        "On each service: what each source saw, and what only you know.",
        "En cada servicio: qué vio cada fuente y lo que solo vos sabés.",
        [
            OPEN_REDIS,
            ("scroll", "text=What the internet saw"),
            ("point", "main .table-wrap >> nth=1"),
        ],
        chapter=("Context", "Contexto"),
    ),
    Beat(
        "How important it is, or whether something else protects it, changes the priority.",
        "Qué tan importante es, o si algo más lo protege, cambia la prioridad.",
        [("point", "form.card")],
        hold=3.6,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("data", BEATS, setup=SETUP))
