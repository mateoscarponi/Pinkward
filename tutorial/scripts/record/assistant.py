"""Video: the remediation assistant (who writes, one explanation, the checks, a person decides).

The practice company uses the built-in offline provider: "Explain this finding" writes the draft
on this computer and nothing leaves it. The script never presses "Mark as reviewed" or "Discard",
and never opens the links in the sources.
"""

from _shared import ORG, Beat, chain, finding_url, record, remember

SETUP_REDIS, OPEN_REDIS = remember(
    "redis", lambda page, base: finding_url(page, base, "Redis or Valkey key-value store")
)


def _draft(page, base):
    page.goto(f"{base}{ORG}/assistant/")
    row = page.locator("tbody tr").filter(has_text="Remote Desktop (RDP)").first
    return base + row.locator("a").first.get_attribute("href")


SETUP_DRAFT, OPEN_DRAFT = remember("draft", _draft)

BEATS = [
    Beat(
        "The assistant explains a problem in plain words, and says where each sentence comes from.",
        "El asistente explica un problema en palabras simples, y dice de dónde sale cada oración.",
        [("goto", f"{ORG}/assistant/"), ("point", "header.page-head")],
        chapter=("Plain words", "Palabras simples"),
        poster=True,
        hold=5.0,
    ),
    Beat(
        "An administrator chooses who writes. The built-in writer sends nothing out.",
        "Un administrador elige quién escribe. El redactor incorporado no manda nada afuera.",
        [("point", "form.form-card")],
        hold=4.8,
    ),
    Beat(
        "On any problem's page, below its plan: Explain this finding.",
        "En la página de cualquier problema, debajo del plan: Explain this finding.",
        [OPEN_REDIS, ("scroll", "#assistant"), ("point", "#assistant button")],
        chapter=("Ask for an explanation", "Pedí una explicación"),
    ),
    Beat(
        "Three short parts: what is going on, why this priority, and what to do.",
        "Tres partes cortas: qué pasa, por qué esta prioridad y qué hacer.",
        [("click", "#assistant button"), ("point", "#assistant .assistant-answer")],
        hold=5.0,
    ),
    Beat(
        "Each sentence ends with its sources, like S1 and S2.",
        "Cada oración termina con sus fuentes, como S1 y S2.",
        [("point", "#assistant details.sources-box")],
    ),
    Beat(
        "Every answer is checked first. One that fails is never shown as advice.",
        "Cada respuesta se revisa primero. Una que falla nunca se muestra como consejo.",
        [OPEN_DRAFT, ("point", "section.card:has(h3:text-is('Checks'))")],
        chapter=("Checked first", "Revisado primero"),
        hold=4.8,
    ),
    Beat(
        "It also says what left the platform. Here, nothing.",
        "También dice qué salió de la plataforma. Acá, nada.",
        [("point", "section.card:has(h3:text-is('What left the platform'))")],
    ),
    Beat(
        "A person decides: Mark as reviewed, or Discard. Both are recorded.",
        "Decide una persona: Mark as reviewed, o Discard. Las dos quedan registradas.",
        [("point", "section.card:has(h3:text-is('Review'))")],
        chapter=("A person decides", "Decide una persona"),
        hold=4.8,
    ),
    Beat(
        "A draft never changes the problem, its plan or its priority.",
        "Un borrador nunca cambia el problema, su plan ni su prioridad.",
        [("clear", None)],
        hold=4.0,
    ),
]

if __name__ == "__main__":
    raise SystemExit(record("assistant", BEATS, setup=chain(SETUP_REDIS, SETUP_DRAFT)))
