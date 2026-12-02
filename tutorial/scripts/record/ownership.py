"""Video 2: prove it's yours (scopes, a DNS challenge, attestations)."""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "Scopes are the networks and domains you control. Breakwater only looks at verified ones.",
        "Los scopes son las redes y dominios que controlás. Breakwater solo mira los verificados.",
        [("goto", f"{ORG}/scopes/"), ("point", "main .table-wrap")],
        chapter=("Scopes", "Scopes"),
        poster=True,
    ),
    Beat(
        "Administrators add a network or a domain here. It starts as Not verified.",
        "Los administradores agregan una red o un dominio acá. Empieza como No verificado.",
        [("point", "form.card")],
    ),
    Beat(
        "Open a scope to prove you control it.",
        "Abrí un scope para probar que lo controlás.",
        [("click", "a.row-link >> text=example.com")],
        chapter=("A DNS challenge", "Un desafío DNS"),
    ),
    Beat(
        "Choose DNS TXT record and create the challenge.",
        "Elegí DNS TXT record y creá el desafío.",
        [("select", ("#id_method", "dns_txt")), ("click", "button:has-text('Create challenge')")],
    ),
    Beat(
        "Publish this value as a TXT record at the name shown. Only your DNS operator can.",
        "Publicá este valor como registro TXT en el nombre indicado. Solo tu operador de DNS puede.",
        [("point", "section.card >> nth=0")],
        hold=4,
    ),
    Beat(
        "Then Check now. A verified domain starts discovery by itself.",
        "Después, Check now. Un dominio verificado arranca el descubrimiento solo.",
        [("point", "button:has-text('Check now')")],
    ),
    Beat(
        "No DNS access? A staff member can attest, and a second person must approve.",
        "¿Sin acceso al DNS? Un miembro del staff puede atestar, y una segunda persona aprueba.",
        [("goto", "/staff/attestations/"), ("point", "header.page-head")],
        chapter=("Attestations", "Atestaciones"),
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("ownership", BEATS))
