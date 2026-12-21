"""Video: cloud accounts (the list, what may be read, one account up close).

The practice company reads one recorded account. The script never presses "Check now" or
"Test the connection": it only points at them.
"""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Pinkward reads your Amazon cloud account to see what it puts on the internet.",
        "Pinkward lee tu cuenta en la nube de Amazon para ver qué pone en internet.",
        [("goto", f"{ORG}/cloud/"), ("point", "header.page-head")],
        chapter=("What your cloud shows", "Qué muestra tu nube"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "One row per account: open storage, open addresses and public databases.",
        "Una fila por cuenta: almacenamiento abierto, direcciones abiertas y bases de datos públicas.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "It may only read: 13 permissions, each explained in one sentence.",
        "Solo puede leer: 13 permisos, cada uno explicado en una oración.",
        [("scroll", "text=What the platform may read"), ("point", "ul.check-list")],
        hold=4.8,
    ),
    Beat(
        "Open an account: four numbers show what it leaves open.",
        "Abrí una cuenta: cuatro números muestran qué deja abierto.",
        [("top", None), ("click", "a.row-link >> nth=0"), ("point", "ul.cards")],
        chapter=("One account up close", "Una cuenta de cerca"),
    ),
    Beat(
        "Each problem gets a priority and a plan, like any other.",
        "Cada problema tiene una prioridad y un plan, como cualquier otro.",
        [("point", "main .table-wrap >> nth=0")],
    ),
    Beat(
        "Below, all it read: storage, machines, databases and firewall rules.",
        "Abajo, todo lo que leyó: almacenamiento, máquinas, bases de datos y reglas de firewall.",
        [("scroll", "text=What the last check read"), ("point", "main .table-wrap >> nth=1")],
        hold=4.6,
    ),
    Beat(
        "Check now reads the account again and compares it with last time.",
        "Check now vuelve a leer la cuenta y la compara con la vez anterior.",
        [("top", None), ("point", "button:has-text('Check now')")],
        chapter=("Only reading", "Solo lectura"),
    ),
    Beat(
        "No key is stored. The owner creates a read-only role, lent for 15 minutes.",
        "No se guarda ninguna clave. El dueño crea un rol de solo lectura, prestado por 15 minutos.",
        [
            ("scroll", "details.explain:has-text('Set up the read-only role')"),
            ("point", "details.explain:has-text('Set up the read-only role')"),
        ],
        hold=5.0,
    ),
    Beat(
        "It never changes anything, and never opens what is stored inside.",
        "Nunca cambia nada, y nunca abre lo que hay guardado adentro.",
        [("clear", None)],
        hold=3.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("cloud", BEATS))
