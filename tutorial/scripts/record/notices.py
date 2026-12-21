"""Video: warnings sent (a new warning, two administrators, the timeline).

The warning goes to a reserved example address, and the throwaway server prints its email on its
own console: nothing leaves the computer.
"""

from _shared import ORG, Beat, record

SECOND_ADMIN = 'form.local-switch button[title="Act as Second admin"]'

BEATS = [
    Beat(
        "A warning tells whoever can fix a problem about it. Two people check it first.",
        "Un aviso le cuenta un problema a quien puede arreglarlo. Antes lo revisan dos personas.",
        [("goto", f"{ORG}/notices/"), ("point", "header.page-head")],
        chapter=("A new warning", "Un aviso nuevo"),
        hold=4.8,
    ),
    Beat(
        "Pick the problem to warn about.",
        "Elegí el problema del que querés avisar.",
        [
            ("click", "header.page-head .actions a.button"),
            ("check", "label:has-text('Remote Desktop (RDP) on') input"),
            ("point", "label:has-text('Remote Desktop (RDP) on')"),
        ],
    ),
    Beat(
        "Then who can fix it, and where you found that contact. Here, an example address.",
        "Después, quién puede arreglarlo y dónde encontraste ese contacto. Acá, una dirección de ejemplo.",
        [
            ("type", ("#id_recipient_email", "security@example.com")),
            ("select", ("#id_contact_source", "manual")),
            ("fill", ("#id_contact_detail", "Training scenario: reserved example address.")),
            ("point", "#id_contact_detail"),
        ],
        hold=4.8,
    ),
    Beat(
        "The message is written for you: short, and without attack details.",
        "El mensaje ya viene escrito: corto, y sin detalles de ataque.",
        [("click", "button:has-text('Create draft')"), ("point", "main pre")],
        chapter=("The message", "El mensaje"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "Submit it. Whoever wrote it can't approve it.",
        "Mandalo a aprobar. Quien lo escribió no puede aprobarlo.",
        [("click", "button:has-text('Submit for approval')"), ("point", "header.page-head")],
        chapter=("Two people", "Dos personas"),
    ),
    Beat(
        "Another administrator approves it, or sends it back to draft.",
        "Otro administrador lo aprueba, o lo devuelve a borrador.",
        [("click", SECOND_ADMIN), ("point", "button:has-text('Approve')")],
        hold=4.6,
    ),
    Beat(
        "Then a person sends it. Here, the email stays on this computer.",
        "Después una persona lo envía. Acá, el correo no sale de esta computadora.",
        [("click", "button:has-text('Approve')"), ("point", "button:text-is('Send')")],
    ),
    Beat(
        "Every step is kept with its date: drafted, submitted, approved, sent.",
        "Cada paso queda con su fecha: borrador, enviado a aprobar, aprobado, enviado.",
        [("click", "button:text-is('Send')"), ("point", "aside")],
        chapter=("Every step, dated", "Cada paso, con fecha"),
        hold=4.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("notices", BEATS))
