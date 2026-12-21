"""Video: tickets and chat (the integrations, one tracker up close, the ticket follows the problem).

The practice company's integrations answer from recordings: "Test the connection" reaches nobody.
The script adds no integration and sends nothing from the practice panel.
"""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Send each problem where your team already works: a tracker, or a chat.",
        "Mandá cada problema adonde ya trabaja tu equipo: un gestor de tareas, o un chat.",
        [("goto", f"{ORG}/tickets/"), ("point", "header.page-head")],
        chapter=("Where your team works", "Donde trabaja tu equipo"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "Your integrations: where each one sends, its state, and its tickets.",
        "Tus integraciones: adónde manda cada una, su estado y sus tickets.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4.6,
    ),
    Beat(
        "Only administrators add one: GitHub, Jira, Slack, Teams, or a signed webhook.",
        "Solo los administradores agregan una: GitHub, Jira, Slack, Teams o un webhook firmado.",
        [("scroll", "form.form-card"), ("point", "form.form-card")],
        hold=4.8,
    ),
    Beat(
        "Here it is GitHub. In practice, nothing leaves: the answers are recordings.",
        "Acá es GitHub. En la práctica no sale nada: las respuestas son grabaciones.",
        [
            ("top", None),
            ("click", "main a:has-text('Infrastructure issues') >> nth=0"),
            ("point", "header.page-head"),
        ],
        chapter=("One tracker up close", "Un gestor de cerca"),
        hold=4.8,
    ),
    Beat(
        "Test the connection checks it works. Send now sends what is waiting.",
        "Test the connection revisa que funcione. Send now manda lo que está esperando.",
        [
            ("click", "button:has-text('Test the connection')"),
            ("point", "header.page-head .actions"),
        ],
        hold=4.8,
    ),
    Beat(
        "Its numbers: open tickets, closed ones, and messages waiting or failed.",
        "Sus números: tickets abiertos, cerrados, y mensajes en espera o fallidos.",
        [("point", "ul.cards")],
    ),
    Beat(
        "Each ticket follows its problem: updated, closed after a retest, reopened if it returns.",
        "Cada ticket sigue a su problema: se actualiza, se cierra tras otra prueba, se reabre si vuelve.",
        [("point", "main .table-wrap >> nth=0")],
        chapter=("The ticket follows the problem", "El ticket sigue al problema"),
        hold=5.0,
    ),
    Beat(
        "Closed as done in GitHub? Here, the problem still waits for a retest.",
        "¿Lo cerraron como hecho en GitHub? Acá, el problema igual espera otra prueba.",
        [("point", "main tr:has-text('#102')")],
        hold=4.8,
    ),
    Beat(
        "To practice, play GitHub's answer with this panel.",
        "Para practicar, hacé de GitHub con este panel.",
        [("scroll", "text=Pretend you work in GitHub"), ("point", "form.form-card >> nth=0")],
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("tickets", BEATS))
