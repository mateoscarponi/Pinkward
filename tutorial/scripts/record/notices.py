"""Video 8: tell the right people (a notice, two-person approval)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "A notice is a short message to whoever runs an exposed system.",
        "Un aviso es un mensaje corto para quien maneja un sistema expuesto.",
        [("goto", f"{ORG}/notices/new"), ("point", "header.page-head")],
        chapter=("A new notice", "Un aviso nuevo"),
        poster=True,
    ),
    Beat(
        "Pick the finding and who to tell. Here, an example address.",
        "Elegí el hallazgo y a quién avisarle. Acá, una dirección de ejemplo.",
        [
            ("check", "label:has-text('Remote Desktop (RDP) on') input"),
            ("type", ("#id_recipient_email", "security@example.com")),
            ("select", ("#id_contact_source", "manual")),
            ("fill", ("#id_contact_detail", "Training scenario: reserved example address.")),
        ],
    ),
    Beat(
        "The text is written for you: what was seen, why it matters, what to do.",
        "El texto ya viene escrito: qué se vio, por qué importa y qué hacer.",
        [("click", "button:has-text('Create draft')"), ("point", "main pre")],
        hold=3.6,
    ),
    Beat(
        "Submit it. A different administrator must approve it.",
        "Mandalo a aprobar. Tiene que aprobarlo otro administrador.",
        [("click", "button:has-text('Submit for approval')")],
        chapter=("Two people", "Dos personas"),
    ),
    Beat(
        "As Second admin: approve it, send it back, or cancel it.",
        "Como Second admin: aprobarlo, devolverlo o cancelarlo.",
        [("click", "form.local-switch button"), ("click", "button:has-text('Approve')")],
    ),
    Beat(
        "Send it. Here, the email stays on this computer. Every step is recorded.",
        "Envialo. Acá el email no sale de esta computadora. Cada paso queda registrado.",
        [("click", "button:has-text('Send')"), ("point", "aside")],
        hold=3.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("notices", BEATS))
