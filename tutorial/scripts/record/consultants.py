"""Video: let a consultant in (what they can do, who can see it now, the form).

The script fills nothing in and lets nobody in: it only points.
"""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Consultants: let an outside expert see your organization, for a purpose and until a date.",
        "Consultants: dejá que un experto de afuera vea tu organización, para algo y hasta una fecha.",
        [("goto", f"{ORG}/consultants/"), ("point", "header.page-head")],
        chapter=("Let an expert in", "Dejá entrar a un experto"),
        poster=True,
        hold=5.0,
    ),
    Beat(
        "Read only, or read and work. Never an administrator.",
        "Solo lectura, o lectura y trabajo. Nunca administrador.",
        [("click", "details.explain summary"), ("point", "details.explain")],
        hold=4.6,
    ),
    Beat(
        "Who can see it now: what each consultant can do, and until when.",
        "Quién puede verla ahora: qué puede hacer cada consultor, y hasta cuándo.",
        [("click", "details.explain summary"), ("point", "main .table-wrap >> nth=0")],
        chapter=("Who can see it now", "Quién puede verla ahora"),
        hold=4.8,
    ),
    Beat(
        "Change or end an access at any time. Every step is written down.",
        "Cambiá o terminá un acceso cuando quieras. Cada paso queda anotado.",
        [("point", "main .table-wrap a.button")],
    ),
    Beat(
        "To let one in: their user name, what they may do, why, and until when.",
        "Para dejar entrar a uno: su usuario, qué puede hacer, para qué y hasta cuándo.",
        [("scroll", "form.form-card"), ("point", "form.form-card")],
        chapter=("Let a consultant in", "Dejá entrar a un consultor"),
        hold=4.8,
    ),
    Beat(
        "Choose Read only whenever reading is enough.",
        "Elegí Read only cuando alcanza con leer.",
        [("point", "form.form-card label.choice >> nth=0")],
    ),
    Beat(
        "Access ends on its last day, and lasts a year at most.",
        "El acceso termina en su último día, y dura como mucho un año.",
        [("clear", None)],
        hold=4.0,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("consultants", BEATS))
