"""Video: alarm rules (what they watch, the bundle, who gets it).

The script points at "Download bundle" without downloading it.
"""

from _shared import ORG, Beat, record

BEATS = [
    Beat(
        "While you fix a problem, keep watch on it. These alarm rules come ready to use.",
        "Mientras arreglás un problema, vigilalo. Estas reglas de alarma vienen listas para usar.",
        [("goto", f"{ORG}/detection/"), ("point", "header.page-head")],
        chapter=("Rules for what is still open", "Reglas para lo que sigue abierto"),
        poster=True,
        hold=4.8,
    ),
    Beat(
        "One row per kind of service you still expose.",
        "Una fila por cada tipo de servicio que todavía exponés.",
        [("point", "main .table-wrap")],
    ),
    Beat(
        "Remote Desktop: one machine of yours, and one rule for a network sensor.",
        "Remote Desktop: una máquina tuya, y una regla para un sensor de red.",
        [("point", "main tr:has-text('Remote Desktop (RDP)')")],
        hold=4.6,
    ),
    Beat(
        "There are rules for network sensors, and for firewall logs if you have no sensor.",
        "Hay reglas para sensores de red, y para registros del firewall si no tenés sensor.",
        [("point", "main .table-wrap + p")],
        hold=4.8,
    ),
    Beat(
        "Download bundle: one ZIP file, with your verified networks already filled in.",
        "Download bundle: un solo archivo ZIP, con tus redes verificadas ya completas.",
        [("point", "header.page-head .actions a.button")],
        chapter=("One file", "Un solo archivo"),
        hold=4.8,
    ),
    Beat(
        "Give it to whoever runs your monitoring. Closing the door is still the fix.",
        "Dáselo a quien maneja tu monitoreo. Cerrar la puerta sigue siendo el arreglo.",
        [("clear", None)],
        hold=4.4,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("alarms", BEATS))
