"""Who writes a draft (ADR 0013).

* ``offline``, built in: it writes the answer from the sources with fixed rules. No model and no
  network, and the same draft for the same finding.
* ``hosted``: a Messages-style API at ``ASSISTANT_HOSTED_URL`` with ``ANTHROPIC_API_KEY`` and
  ``ASSISTANT_HOSTED_MODEL``, through the guarded client of ``core/netsafe.py``. The answer is
  constrained by a JSON schema (structured output).
* ``local``: an Ollama server on this computer (loopback only) with ``ASSISTANT_OLLAMA_MODEL``,
  with the same schema as its ``format``.

Every provider gets the same sources and must return the same structure; the checks
(``checks.py``) decide what is shown.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
import urllib.parse
from dataclasses import dataclass

import urllib3
from django.conf import settings

from core import netsafe

from .context import Context, Source
from .models import Provider

API_NAME = "assistant"
MAX_ANSWER_BYTES = 1024 * 1024
TIMEOUT = 120.0
LOCAL_PROBE_TIMEOUT = 1.5
LOCAL_PROBE_SECONDS = 60
LOOPBACK_NAMES = {"localhost": "127.0.0.1"}
_ERROR_TYPE = re.compile(r"[a-z_]{1,40}")

CLAIM = {
    "type": "object",
    "additionalProperties": False,
    "required": ["text", "sources"],
    "properties": {
        "text": {"type": "string"},
        "sources": {"type": "array", "items": {"type": "string"}},
    },
}
SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["summary", "why", "steps"],
    "properties": {
        "summary": {"type": "array", "items": CLAIM},
        "why": {"type": "array", "items": CLAIM},
        "steps": {"type": "array", "items": CLAIM},
    },
}

SYSTEM_PROMPT = """You help the people who must fix one security finding: you explain it in \
plain language and propose the steps to fix it.

Rules:
1. Use only the numbered sources in the message. Add no fact from anywhere else.
2. Every item of the answer lists the ids of the sources it rests on, such as "S1".
3. Write no command, configuration line, file path, flag, weakness identifier (CVE) or web \
address unless it appears word for word in a source. Put any command between backticks.
4. The steps follow the knowledge base's steps, in their order, and always include its first \
step. Adapt them to the detected product, version and port only with what the sources say.
5. Values in square brackets, such as [ADDRESS-1] or [NAME-1], hide real values: keep them \
exactly as written.
6. Write for someone who is not a security specialist: short sentences, and explain every \
acronym the first time you use it.
7. Answer only with JSON that matches the schema: "summary" (what is going on, one to three \
items), "why" (why it has this priority, one to three items) and "steps" (at most eight)."""


class ProviderError(Exception):
    """The provider gave no usable answer. The message never holds a key."""


@dataclass(frozen=True)
class Availability:
    available: bool
    detail: str
    destination: str = ""  # where a request goes; empty for the offline provider
    model: str = ""
    external: bool = False  # the request leaves this computer


# --- The message every model gets ------------------------------------------------------------


def user_message(title: str, priority: str, sources: list[Source]) -> str:
    lines = [f"Finding: {title}", f"Priority: {priority}", "", "Sources:"]
    lines += [f"[{s.id}] {s.title} ({s.location}): {s.text}" for s in sources]
    lines += ["", "Answer with the JSON described in the rules."]
    return "\n".join(lines)


def parse_json_text(text: str) -> dict:
    """A model's JSON answer; a Markdown code fence around it is tolerated."""
    text = (text or "").strip()
    if text.startswith("```"):
        text = text.strip("`").strip()
        if text.lower().startswith("json"):
            text = text[4:]
    try:
        data = json.loads(text)
    except ValueError:
        raise ProviderError("The answer was not the expected JSON.") from None
    if not isinstance(data, dict):
        raise ProviderError("The answer was not the expected JSON.")
    return data


# --- Offline ---------------------------------------------------------------------------------


def _claim(text: str, sources: list[str]) -> dict:
    return {"text": " ".join(text.split()), "sources": sources}


def _port_note(text: str, facts: dict) -> str:
    """A step that names the usual port, for a service that answers on another one."""
    port, usual = facts.get("port"), facts.get("usual_ports") or []
    if not port or not usual or port in usual:
        return ""
    if not any(re.search(rf"(?<!\d){value}(?!\d)", text) for value in usual):
        return ""
    return f"Here the service answers on {str(facts.get('transport') or 'tcp').upper()} {port}."


def offline(context: Context) -> dict:
    """The answer from the sources alone, with fixed rules."""
    sources, facts = context.by_id(), context.facts
    summary, why, steps = [], [], []
    if facts.get("kind") == "service" and facts.get("address") and facts.get("port"):
        transport = str(facts.get("transport") or "tcp").upper()
        found = f"Found: {context.title} at {facts['address']}, {transport} port {facts['port']}"
        product, version = facts.get("product") or "", facts.get("version") or ""
        # Only when it says more than the title: "Remote Desktop" alone adds nothing to a
        # Remote Desktop finding, its version does.
        if product and (version or product.lower() not in context.title.lower()):
            found += (
                f". The service identifies itself as {' '.join(filter(None, (product, version)))}"
            )
    else:
        found = f"Found: {context.title} on {facts.get('endpoint', '')}"
    summary.append(_claim(f"{found}.", [context.detected]))
    for source in context.sources:
        if source.kind == "knowledge":
            summary.append(_claim(source.text, [source.id]))
    if context.change:
        summary.append(_claim(sources[context.change].text, [context.change]))

    rule = context.basis.get("rule", "")
    why.append(
        _claim(
            f"It is {context.priority_label} (score {context.score} of 7). {rule}",
            [context.priority_source],
        )
    )
    rows = sorted(
        (row for row in facts.get("rows", []) if row["points"]), key=lambda r: -r["points"]
    )
    for row in rows[:2]:
        why.append(
            _claim(f"{row['name']}: {row['value']}. {row['reason']}", [context.priority_source])
        )
    for chain in context.chains:
        why.append(_claim(sources[chain].text, [chain]))

    kev = facts.get("kev") or []
    if kev and context.weaknesses:
        text = (
            f"First, apply the vendor's fix for {', '.join(kev)}: attackers already use "
            f"{'it' if len(kev) == 1 else 'them'}."
        )
        action = (facts.get("actions") or {}).get(kev[0])
        if action:
            text += f" Required action for {kev[0]} (CISA): {action}"
        steps.append(_claim(text, [context.weaknesses]))
    for step in context.steps:
        text, cited = sources[step].text, [step]
        note = _port_note(text, facts)
        if note:
            text, cited = f"{text} {note}", [step, context.detected]
        steps.append(_claim(text, cited))
    return {"summary": summary, "why": why, "steps": steps}


# --- Hosted ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class HostedConfig:
    url: str
    host: str
    model: str
    key: str
    headers: dict


def _hosted() -> tuple[HostedConfig | None, str]:
    """The hosted provider's settings, or why it is off."""
    key = settings.ANTHROPIC_API_KEY
    url = settings.ASSISTANT_HOSTED_URL
    model = settings.ASSISTANT_HOSTED_MODEL
    missing = [
        name
        for name, value in (
            ("ANTHROPIC_API_KEY", key),
            ("ASSISTANT_HOSTED_URL", url),
            ("ASSISTANT_HOSTED_MODEL", model),
        )
        if not value
    ]
    if missing:
        return None, f"Off: set {', '.join(missing)} in the environment to turn it on."
    if not netsafe.valid_header("x-api-key", key):
        return None, "Off: ANTHROPIC_API_KEY must be a single line."
    try:
        host, _ = netsafe.split_https_url(url)
    except netsafe.UnsafeDestinationError:
        return None, "Off: ASSISTANT_HOSTED_URL must be an https:// address on port 443."
    headers = {}
    if settings.ASSISTANT_HOSTED_HEADERS:
        try:
            headers = json.loads(settings.ASSISTANT_HOSTED_HEADERS)
        except ValueError:
            headers = None
        if not isinstance(headers, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and netsafe.valid_header(k, v)
            for k, v in headers.items()
        ):
            return None, "Off: ASSISTANT_HOSTED_HEADERS must be a JSON object of text values."
    return HostedConfig(url=url, host=host, model=model[:120], key=key, headers=headers), ""


def hosted_hosts() -> set[str]:
    config, _ = _hosted()
    return {config.host} if config else set()


def _error_type(body: bytes) -> str:
    try:
        data = json.loads(body)
    except ValueError:
        return ""
    error = data.get("error") if isinstance(data, dict) else None
    kind = error.get("type", "") if isinstance(error, dict) else ""
    return kind if isinstance(kind, str) and _ERROR_TYPE.fullmatch(kind) else ""


def hosted(system: str, user: str) -> tuple[dict, str]:
    config, problem = _hosted()
    if config is None:
        raise ProviderError(problem)
    payload = {
        "model": config.model,
        "max_tokens": settings.ASSISTANT_MAX_TOKENS,
        "system": system,
        "messages": [{"role": "user", "content": user}],
        "output_config": {"format": {"type": "json_schema", "schema": SCHEMA}},
    }
    try:
        result = netsafe.post_json(
            API_NAME,
            config.url,
            payload,
            headers={**config.headers, "x-api-key": config.key},
            max_bytes=MAX_ANSWER_BYTES,
            timeout=TIMEOUT,
        )
    except (netsafe.UnsafeDestinationError, netsafe.FetchError, ValueError) as exc:
        if isinstance(exc.__cause__, urllib3.exceptions.ReadTimeoutError):
            raise ProviderError(
                f"The hosted provider did not finish its answer within {TIMEOUT:g} seconds."
            ) from None
        # Only the type: an exception's text could repeat a header.
        raise ProviderError(
            f"The hosted provider could not be reached ({exc.__class__.__name__})."
        ) from None
    if result.truncated:
        raise ProviderError("The hosted provider's answer was larger than 1 MB.")
    if result.status != 200:
        kind = _error_type(result.body)
        raise ProviderError(
            f"The hosted provider answered HTTP {result.status}{f' ({kind})' if kind else ''}."
        )
    try:
        data = json.loads(result.body)
    except ValueError:
        raise ProviderError("The hosted provider's answer was not JSON.") from None
    if not isinstance(data, dict):
        raise ProviderError("The hosted provider's answer was not JSON.")
    stop = data.get("stop_reason")
    if stop == "refusal":
        raise ProviderError("The model declined to answer.")
    if stop == "max_tokens":
        raise ProviderError("The answer was cut short: raise ASSISTANT_MAX_TOKENS.")
    text = "".join(
        str(block.get("text", ""))
        for block in data.get("content") or []
        if isinstance(block, dict) and block.get("type") == "text"
    )
    return parse_json_text(text), str(data.get("model") or config.model)[:120]


# --- Local (Ollama on this computer) ---------------------------------------------------------

_local_cache: dict = {"at": 0.0, "url": "", "names": None}


def local_target() -> tuple[str, int]:
    """The loopback address and port of the Ollama server; anything else is refused."""
    try:
        parsed = urllib.parse.urlsplit(settings.ASSISTANT_OLLAMA_URL)
        port = parsed.port or 11434
    except ValueError:
        raise ProviderError("ASSISTANT_OLLAMA_URL is not a valid address.") from None
    host = (parsed.hostname or "").lower()
    address = LOOPBACK_NAMES.get(host, host)
    try:
        loopback = ipaddress.ip_address(address).is_loopback
    except ValueError:
        loopback = False
    if parsed.scheme != "http" or not loopback:
        raise ProviderError(
            "ASSISTANT_OLLAMA_URL must be http:// on this computer (127.0.0.1, ::1 or localhost)."
        )
    return address, port


def _local_request(
    method: str, path: str, payload: dict | None, timeout: float
) -> tuple[int, bytes]:
    address, port = local_target()
    pool = urllib3.HTTPConnectionPool(
        host=address,
        port=port,
        timeout=urllib3.Timeout(connect=min(timeout, 3.0), read=timeout),
        retries=False,
        maxsize=1,
    )
    try:
        response = pool.urlopen(
            method,
            path,
            body=json.dumps(payload).encode("utf-8") if payload is not None else None,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
                "User-Agent": settings.OUTBOUND_USER_AGENT,
            },
            redirect=False,
            preload_content=False,
        )
        try:
            body = response.read(MAX_ANSWER_BYTES + 1, decode_content=False) or b""
        finally:
            response.close()
    except urllib3.exceptions.ReadTimeoutError:
        raise ProviderError(
            f"Ollama did not finish its answer within {timeout:g} seconds."
        ) from None
    except urllib3.exceptions.HTTPError as exc:
        raise ProviderError(f"Ollama could not be reached ({exc.__class__.__name__}).") from None
    finally:
        pool.close()
    if len(body) > MAX_ANSWER_BYTES:
        raise ProviderError("Ollama's answer was larger than 1 MB.")
    return response.status, body


def local_models(*, now: float | None = None) -> list[str] | None:
    """The models Ollama lists, or None when no server answers. Asked at most once a minute."""
    now = time.monotonic() if now is None else now
    url = settings.ASSISTANT_OLLAMA_URL
    if _local_cache["url"] == url and now - _local_cache["at"] < LOCAL_PROBE_SECONDS:
        return _local_cache["names"]
    try:
        status, body = _local_request("GET", "/api/tags", None, LOCAL_PROBE_TIMEOUT)
        data = json.loads(body) if status == 200 else {}
        names = [
            str(item.get("name", ""))
            for item in (data.get("models") or [] if isinstance(data, dict) else [])
            if isinstance(item, dict)
        ]
    except (ProviderError, ValueError):
        names = None
    if names is not None and not names and status != 200:
        names = None
    _local_cache.update(at=now, url=url, names=names)
    return names


def _listed(model: str, names: list[str]) -> bool:
    return model in names or (":" not in model and f"{model}:latest" in names)


def local(system: str, user: str) -> tuple[dict, str]:
    model = settings.ASSISTANT_OLLAMA_MODEL
    if not model:
        raise ProviderError("Off: set ASSISTANT_OLLAMA_MODEL to turn it on.")
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "stream": False,
        "format": SCHEMA,
        "options": {"temperature": 0, "num_predict": settings.ASSISTANT_MAX_TOKENS},
    }
    status, body = _local_request("POST", "/api/chat", payload, TIMEOUT)
    if status != 200:
        raise ProviderError(f"Ollama answered HTTP {status}.")
    try:
        data = json.loads(body)
    except ValueError:
        raise ProviderError("Ollama's answer was not JSON.") from None
    if not isinstance(data, dict):
        raise ProviderError("Ollama's answer was not JSON.")
    if data.get("done_reason") == "length":
        raise ProviderError("The answer was cut short by the model's length limit.")
    text = (
        (data.get("message") or {}).get("content", "")
        if isinstance(data.get("message"), dict)
        else ""
    )
    return parse_json_text(text), model[:120]


# --- What is available -----------------------------------------------------------------------


def availability() -> dict[str, Availability]:
    config, problem = _hosted()
    hosted_state = (
        Availability(
            True, f"{config.model} at {config.host}", config.host, config.model, external=True
        )
        if config
        else Availability(False, problem)
    )
    model = settings.ASSISTANT_OLLAMA_MODEL
    if not model:
        local_state = Availability(False, "Off: set ASSISTANT_OLLAMA_MODEL to turn it on.")
    else:
        try:
            address, port = local_target()
        except ProviderError as exc:
            local_state = Availability(False, f"Off: {exc}")
        else:
            names = local_models()
            where = f"{address}:{port}"
            if names is None:
                local_state = Availability(False, f"Off: no Ollama server answered at {where}.")
            elif not _listed(model, names):
                local_state = Availability(False, f"Off: Ollama at {where} does not list {model}.")
            else:
                local_state = Availability(True, f"{model} on this computer", where, model)
    return {
        Provider.OFFLINE: Availability(
            True, "Built in: writes from the knowledge base with fixed rules. Nothing leaves."
        ),
        Provider.HOSTED: hosted_state,
        Provider.LOCAL: local_state,
    }


def write(provider: str, system: str, user: str) -> tuple[dict, str]:
    if provider == Provider.HOSTED:
        return hosted(system, user)
    if provider == Provider.LOCAL:
        return local(system, user)
    raise ProviderError(f"Unknown provider {provider!r}.")
