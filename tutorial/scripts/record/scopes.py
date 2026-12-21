"""Video: prove what is yours (the list, the proof of one domain, a DNS challenge).

Creating a challenge only makes a token in the throwaway copy. The script never presses "Check
now", which would look up a real name.
"""

from _shared import ORG, Beat, record, remember, scope_url

SETUP, OPEN_DOMAIN = remember("domain", lambda page, base: scope_url(page, base, "example.com"))
PROVE = "form.card.narrow"

BEATS = [
    Beat(
        "My domains and networks: what you proved is yours. Pinkward looks only at these.",
        "My domains and networks: lo que probaste que es tuyo. Pinkward mira solo esto.",
        [("goto", f"{ORG}/scopes/"), ("point", "header.page-head")],
        chapter=("Your list", "Tu lista"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "Each one shows its status. Verified means proven, until this date.",
        "Cada uno muestra su estado. Verified quiere decir probado, hasta esta fecha.",
        [("point", "main .table-wrap")],
    ),
    Beat(
        "To add a domain or a network, fill in this form.",
        "Para agregar un dominio o una red, completá este formulario.",
        [("point", "form.card")],
    ),
    Beat(
        "Open one to see its proof. A staff member confirmed this one.",
        "Abrí uno para ver su prueba. A este lo confirmó una persona del equipo.",
        [OPEN_DOMAIN, ("point", "section.card")],
        chapter=("The proof", "La prueba"),
    ),
    Beat(
        "To prove it another way, choose a method.",
        "Para probarlo de otra forma, elegí un método.",
        [("select", (f"{PROVE} select", "dns_txt")), ("point", PROVE)],
    ),
    Beat(
        "With DNS, Pinkward gives you one line to publish at your DNS provider.",
        "Con DNS, Pinkward te da una línea para publicar en tu proveedor de DNS.",
        [("click", f"{PROVE} button"), ("point", "section.card >> nth=0")],
        chapter=("A DNS record", "Un registro DNS"),
        hold=5.0,
    ),
    Beat(
        "Once it is live, Check now looks it up. In practice, skip this step.",
        "Cuando está publicada, Check now la busca. En la práctica, salteá este paso.",
        [("point", "button:has-text('Check now')")],
        hold=4.8,
    ),
    Beat(
        "Anything you have not proved is thrown away before it is stored.",
        "Lo que no probaste se descarta antes de guardarse.",
        [("clear", None)],
        hold=3.8,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("scopes", BEATS, setup=SETUP))
