"""Video: mail in your name (the domains, the six steps, who sends as you).

The script uploads nothing and marks no sender: it only points.
"""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Anyone can put your domain in an email's From line. Mail providers check it.",
        "Cualquiera puede poner tu dominio como remitente de un correo. Los proveedores lo controlan.",
        [("goto", f"{ORG}/mail/"), ("point", "header.page-head")],
        chapter=("Mail in your name", "Correo a tu nombre"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "Each domain shows its policy now, its step, and what needs attention.",
        "Cada dominio muestra su política actual, su paso y lo que necesita atención.",
        [("point", "main .table-wrap >> nth=0")],
        hold=4.6,
    ),
    Beat(
        "Providers send a report every day. Upload them here, up to 20 files at a time.",
        "Los proveedores mandan un informe por día. Subilos acá, hasta 20 archivos por vez.",
        [("scroll", "form.form-card"), ("point", "form.form-card")],
        hold=4.8,
    ),
    Beat(
        "The last 14 days: messages seen, how many pass, and fake mail delivered.",
        "Los últimos 14 días: mensajes vistos, cuántos pasan y correo falso entregado.",
        [("top", None), ("click", "main a.row-link >> nth=0"), ("point", "ul.cards")],
        chapter=("Six steps", "Seis pasos"),
        hold=4.8,
    ),
    Beat(
        "Six steps, from only watching to refusing fake mail. This domain is on step 3.",
        "Seis pasos, desde solo mirar hasta rechazar el correo falso. Este dominio está en el paso 3.",
        [("point", "ol.steps")],
        hold=5.0,
    ),
    Beat(
        "The next record comes ready to copy, once the evidence is enough.",
        "El próximo registro viene listo para copiar, cuando la evidencia alcanza.",
        [("point", "ol.steps pre")],
        hold=4.6,
    ),
    Beat(
        "Your own server fails. Fix it first, or your real mail gets blocked.",
        "Tu propio servidor falla. Arreglalo primero, o se bloquea tu correo real.",
        [("scroll", "#senders"), ("point", "#senders .table-wrap >> nth=0")],
        chapter=("Who sends as you", "Quién manda a tu nombre"),
        hold=4.8,
    ),
    Beat(
        "Nobody recognized these. Mark each one as yours or not yours.",
        "Nadie reconoció a estos. Marcá cada uno como tuyo o no tuyo.",
        [("point", "#senders .table-wrap >> nth=1")],
        hold=4.6,
    ),
    Beat(
        "Pinkward never changes your DNS. You publish each record.",
        "Pinkward nunca cambia tu DNS. Vos publicás cada registro.",
        [("clear", None)],
        hold=3.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("mail", BEATS))
