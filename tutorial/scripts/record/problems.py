"""Video: problems to fix (the list and its filters, one problem's plan, its status, time to fix).

The script points at "Retest this finding", "Prepare a notice" and the status form without
pressing them.
"""

from _shared import ORG, Beat, record

VPN = "main a:has-text('VPN or remote-access gateway') >> nth=0"

BEATS = [
    Beat(
        "Every problem found, most urgent first, each with a plan and a deadline.",
        "Cada problema encontrado, lo más urgente primero, con un plan y un plazo.",
        [("goto", f"{ORG}/findings/"), ("point", "header.page-head")],
        chapter=("What to fix", "Qué arreglar"),
        poster=True,
        hold=4.6,
    ),
    Beat(
        "Filters: open, overdue, due soon, waiting for approval, accepted and resolved.",
        "Filtros: abiertos, vencidos, por vencer, esperando aprobación, aceptados y resueltos.",
        [("point", "nav.filter-bar")],
        hold=4.8,
    ),
    Beat(
        "Always the same order: urgency, then how likely an attack is, then age.",
        "Siempre el mismo orden: urgencia, después qué tan probable es un ataque, después antigüedad.",
        [("point", "main .table-wrap")],
        hold=4.8,
    ),
    Beat(
        "The deadline shows the days left, or how long it is overdue.",
        "El plazo muestra los días que quedan, o cuánto lleva vencido.",
        [("point", "td.nowrap >> nth=0")],
    ),
    Beat(
        "Its page says what is wrong, on which machine, and how urgent it is.",
        "Su página dice qué está mal, en qué máquina y qué tan urgente es.",
        [("click", VPN), ("point", "header.page-head")],
        chapter=("One problem, one plan", "Un problema, un plan"),
        hold=4.6,
    ),
    Beat(
        "How to fix it: plain steps, closing the door first. Tick each one as you go.",
        "Cómo arreglarlo: pasos simples, primero cerrar la puerta. Marcá cada uno al avanzar.",
        [("point", "ol.steps")],
        hold=5.0,
    ),
    Beat(
        "Retest it, or prepare a notice for whoever can fix it.",
        "Volvé a probarlo, o prepará un aviso para quien pueda arreglarlo.",
        [("point", "header.page-head .actions")],
    ),
    Beat(
        "Done? Report it as fixed. It waits for a new check to confirm it.",
        "¿Listo? Reportalo como arreglado. Espera que un nuevo control lo confirme.",
        [("scroll", "aside form.card"), ("point", "aside form.card")],
        chapter=("Where it stands", "En qué estado está"),
        hold=4.8,
    ),
    Beat(
        "Tickets and chat: where this problem went in your team's tools.",
        "Tickets and chat: a dónde fue este problema en las herramientas de tu equipo.",
        [("point", "#tickets")],
    ),
    Beat(
        "Administrators choose how many days each level of urgency gets.",
        "Los administradores eligen cuántos días tiene cada nivel de urgencia.",
        [("goto", f"{ORG}/findings/targets"), ("point", "form.form-card")],
        chapter=("Time to fix", "Tiempo para arreglar"),
        hold=4.8,
    ),
    Beat(
        "Past the deadline, it is retested. A fix nobody confirmed goes back to open.",
        "Pasado el plazo, se vuelve a probar. Un arreglo que nadie confirmó vuelve a abrirse.",
        [("point", ".grid-2 .card >> nth=1")],
        hold=5.0,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("problems", BEATS))
