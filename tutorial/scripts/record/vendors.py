"""Video: vendor access (the register, one access up close, reviews and reminders).

The script points at "Add a vendor", "Record an access" and "Review now" without saving anything.
"""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Vendor access: the outside companies that can get into your systems, and until when.",
        "Vendor access: las empresas de afuera que pueden entrar a tus sistemas, y hasta cuándo.",
        [("goto", f"{ORG}/vendors/"), ("point", "header.page-head")],
        chapter=("Who can get in", "Quién puede entrar"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "Add the company first, then record each way it gets in.",
        "Primero agregá la empresa, después anotá cada forma en que entra.",
        [("point", "header.page-head .actions")],
    ),
    Beat(
        "Four numbers: vendors, active accesses, past their end date, and late reviews.",
        "Cuatro números: proveedores, accesos activos, vencidos y revisiones atrasadas.",
        [("point", "ul.cards")],
        hold=4.8,
    ),
    Beat(
        "Needs attention: an access past its end date, a late review, or one ending soon.",
        "Needs attention: un acceso vencido, una revisión atrasada o uno que termina pronto.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "This VPN account should already have ended.",
        "Esta cuenta de VPN ya tendría que haber terminado.",
        [
            ("click", "main .table-wrap >> nth=0 >> a.row-link >> nth=0"),
            ("point", "header.page-head"),
        ],
        chapter=("One access up close", "Un acceso de cerca"),
    ),
    Beat(
        "The facts: how it gets in, who answers for it, until when, and its last review.",
        "Los datos: cómo entra, quién responde, hasta cuándo y su última revisión.",
        [("point", ".detail-grid .card >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "What it reaches, and the problem it opened. Remote access raises the priority.",
        "A qué llega, y el problema que abrió. El acceso remoto sube la prioridad.",
        [("scroll", "text=What it reaches"), ("point", "main .table-wrap >> nth=0")],
        hold=4.8,
    ),
    Beat(
        "Still needed? Review now records that someone checked it. If not, mark it as ended.",
        "¿Todavía hace falta? Review now anota que alguien lo revisó. Si no, marcalo como terminado.",
        [("top", None), ("point", "header.page-head .actions a.button >> nth=1")],
        chapter=("Review it", "Revisalo"),
        hold=5.0,
    ),
    Beat(
        "Two weeks before a review or an end date, the person in charge gets an email.",
        "Dos semanas antes de una revisión o de un vencimiento, el responsable recibe un correo.",
        [("clear", None)],
        hold=4.4,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("vendors", BEATS))
