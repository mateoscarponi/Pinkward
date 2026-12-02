"""Video 5: bring in what others already see (imports, Shodan, context)."""

from _shared import ORG, Beat, record, remember


def _redis(page, base):
    page.goto(f"{base}{ORG}/inventory/assets/")
    return base + page.locator("a.row-link", has_text="6379").first.get_attribute("href")


SETUP, OPEN_REDIS = remember("redis", _redis)

BEATS = [
    Beat(
        "Import a Shadowserver report or your own inventory. Rows outside your scopes are discarded.",
        "Importá un reporte de Shadowserver o tu inventario. Las filas fuera de tus scopes se descartan.",
        [("goto", f"{ORG}/inventory/imports/"), ("point", "form.card")],
        chapter=("Imports", "Importaciones"),
        poster=True,
    ),
    Beat(
        "A search engine already scanned the internet. Asking it sends nothing to your systems.",
        "Un buscador ya escaneó internet. Preguntarle no manda nada a tus sistemas.",
        [("point", "section.search-card")],
        hold=4,
        chapter=("What the internet sees", "Lo que ve internet"),
    ),
    Beat(
        "One verified address at a time. Training data use recorded answers.",
        "Una dirección verificada por vez. Los datos de práctica usan respuestas grabadas.",
        [("click", "section.search-card button")],
    ),
    Beat(
        "On a service, see what each source saw, and tell Breakwater what only you know.",
        "En un servicio, mirá qué vio cada fuente y contale a Breakwater lo que solo vos sabés.",
        [
            OPEN_REDIS,
            ("scroll", "text=What the internet saw"),
            ("point", "main .table-wrap >> nth=1"),
        ],
        chapter=("Context", "Contexto"),
    ),
    Beat(
        "Criticality, a compensating control or a decoy change the priority.",
        "La criticidad, un control compensatorio o un señuelo cambian la prioridad.",
        [("point", "form.card")],
        hold=3.6,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("data", BEATS, setup=SETUP))
