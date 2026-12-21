"""Video: the consultant's portfolio (acting as the consultant, the rows, sorting, one organization)."""

from _shared import ORG, Beat, record

CONSULTANT = 'form.local-switch button[title="Act as Consultant"]'

BEATS = [
    Beat(
        "A consultant sees every organization that let them in. Act as one here.",
        "Un consultor ve cada organización que lo dejó entrar. Actuá como uno acá.",
        [("goto", f"{ORG}/"), ("point", CONSULTANT)],
        chapter=("The consultant's view", "La vista del consultor"),
        hold=4.6,
    ),
    Beat(
        "The portfolio puts each organization side by side.",
        "El portafolio pone cada organización una al lado de la otra.",
        [("click", CONSULTANT), ("point", "header.page-head")],
        poster=True,
    ),
    Beat(
        "An access ends soon. If the work goes on, ask that organization to extend it.",
        "Un acceso termina pronto. Si el trabajo sigue, pedile a esa organización que lo extienda.",
        [("point", "main p.message-warning")],
        hold=4.8,
    ),
    Beat(
        "Each row: open problems by urgency, late ones, fixes on time, and the score.",
        "Cada fila: problemas abiertos por urgencia, atrasados, arreglos a tiempo y el puntaje.",
        [("point", "main .table-wrap")],
        chapter=("Each one on its own", "Cada una por separado"),
        hold=5.0,
    ),
    Beat(
        "Sort by most to do, lowest score, most late, or name.",
        "Ordená por más tareas, menor puntaje, más atrasos o nombre.",
        [("click", "nav.segmented a >> nth=1"), ("point", "nav.segmented")],
    ),
    Beat(
        "Nothing is added up: each row is read through its own access.",
        "Nada se suma: cada fila se lee con su propio acceso.",
        [("point", "main .table-wrap tbody tr >> nth=0")],
        hold=4.6,
    ),
    Beat(
        "Open a row to work inside that organization, with the access it gave you.",
        "Abrí una fila para trabajar dentro de esa organización, con el acceso que te dio.",
        [("click", "main .table-wrap a:has-text('Saltmarsh') >> nth=0"), ("point", "nav.sidebar")],
        chapter=("Inside one organization", "Dentro de una organización"),
        hold=4.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("portfolio", BEATS))
