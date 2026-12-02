"""Video 8: tell the right people (a notice, two-person approval)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "A notice is a short message to whoever is responsible for an exposed system.",
        "Un aviso es un mensaje corto a quien es responsable de un sistema expuesto.",
        [("goto", f"{ORG}/notices/new"), ("point", "header.page-head")],
        chapter=("A new notice", "Un aviso nuevo"),
        poster=True,
    ),
    Beat(
        "Pick the finding and an authoritative contact. Here, a reserved example address.",
        "Elegí el hallazgo y un contacto autorizado. Acá, una dirección de ejemplo reservada.",
        [
            ("check", "label:has-text('Remote Desktop (RDP) on') input"),
            ("type", ("#id_recipient_email", "security@example.com")),
            ("select", ("#id_contact_source", "manual")),
            ("fill", ("#id_contact_detail", "Training scenario: reserved example address.")),
        ],
    ),
    Beat(
        "The message comes from a fixed template: what was seen, why it matters, what to do.",
        "El mensaje sale de una plantilla fija: qué se vio, por qué importa, qué hacer.",
        [("click", "button:has-text('Create draft')"), ("point", "main pre")],
        hold=3.6,
    ),
    Beat(
        "Submit it. A different administrator must approve it.",
        "Envialo a aprobación. Tiene que aprobarlo otro administrador.",
        [("click", "button:has-text('Submit for approval')")],
        chapter=("Two-person approval", "Aprobación de dos personas"),
    ),
    Beat(
        "As Second admin: approve, send back to draft, or cancel.",
        "Como Second admin: aprobar, devolver a borrador o cancelar.",
        [("click", "form.local-switch button"), ("click", "button:has-text('Approve')")],
    ),
    Beat(
        "Send it. Here email only prints on this computer. The timeline records every step.",
        "Envialo. Acá el email solo se imprime en esta computadora. La línea de tiempo registra cada paso.",
        [("click", "button:has-text('Send')"), ("point", "aside")],
        hold=3.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("notices", BEATS))
