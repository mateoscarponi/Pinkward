"""Video: what the internet sees (confirmed names, names to verify, the latest searches)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "From your verified domain, Pinkward lists every public name and address of yours.",
        "Desde tu dominio verificado, Pinkward lista cada nombre y dirección pública tuya.",
        [("goto", f"{ORG}/inventory/surface/"), ("point", "header.page-head")],
        chapter=("What it found", "Lo que encontró"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "Confirmed: names inside what you proved, with the addresses they point to.",
        "Confirmed: nombres dentro de lo que probaste, con las direcciones a las que apuntan.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "Names outside what you proved wait in To verify. They are never tested.",
        "Los nombres fuera de lo probado esperan en To verify. Nunca se prueban.",
        [("scroll", "text=To verify"), ("point", "main .table-wrap >> nth=2")],
        chapter=("To verify", "Para verificar"),
        hold=4.8,
    ),
    Beat(
        "If one is yours, prove it first. Then it is checked like the rest.",
        "Si uno es tuyo, probalo primero. Después se revisa como el resto.",
        [("point", "button:has-text('Verify example.net')")],
    ),
    Beat(
        "Every search is listed with its date. It repeats by itself every week.",
        "Cada búsqueda queda anotada con su fecha. Se repite sola cada semana.",
        [("scroll", "text=Latest searches"), ("point", "main .table-wrap >> nth=-1")],
        chapter=("Every week", "Cada semana"),
    ),
    Beat(
        "Discover again now searches at once. Here, the answers are recorded.",
        "Discover again now busca en el momento. Acá, las respuestas están grabadas.",
        [("top", None), ("point", "header .actions button")],
    ),
    Beat(
        "The names come from public records. No search touches your machines.",
        "Los nombres salen de registros públicos. Ninguna búsqueda toca tus máquinas.",
        [("click", "details.explain summary"), ("point", "details.explain")],
        hold=5.0,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("surface", BEATS))
