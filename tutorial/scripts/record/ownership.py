"""Video 2: prove it's yours (scopes, a DNS challenge, attestations)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Scopes are the domains and networks that are yours. Breakwater only looks at the Verified ones.",
        "Los scopes son los dominios y redes que son tuyos. Breakwater solo mira los que dicen Verified.",
        [("goto", f"{ORG}/scopes/"), ("point", "main .table-wrap")],
        chapter=("Scopes", "Scopes"),
        poster=True,
    ),
    Beat(
        "Add a domain or a network here. It starts as Not verified.",
        "Agregá un dominio o una red acá. Empieza como Not verified.",
        [("point", "form.card")],
    ),
    Beat(
        "Open it to prove it's yours.",
        "Abrilo para probar que es tuyo.",
        [("click", "a.row-link >> text=example.com")],
        chapter=("Prove a domain", "Probar un dominio"),
    ),
    Beat(
        "Choose DNS TXT record and press Create challenge.",
        "Elegí DNS TXT record y apretá Create challenge.",
        [("select", ("#id_method", "dns_txt")), ("click", "button:has-text('Create challenge')")],
    ),
    Beat(
        "Publish this record in your DNS, or ask whoever manages it.",
        "Publicá este registro en tu DNS, o pedíselo a quien lo maneja.",
        [("point", "section.card >> nth=0")],
        hold=4,
    ),
    Beat(
        "Then press Check now. Once it's Verified, Breakwater starts looking on its own.",
        "Después apretá Check now. Cuando queda Verified, Breakwater empieza a buscar solo.",
        [("point", "button:has-text('Check now')")],
    ),
    Beat(
        "No DNS access? Someone on staff can vouch for it, and a second person approves.",
        "¿Sin acceso al DNS? Alguien del staff puede confirmarlo, y una segunda persona lo aprueba.",
        [("goto", "/staff/attestations/"), ("point", "header.page-head")],
        chapter=("Without DNS access", "Sin acceso al DNS"),
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("ownership", BEATS))
