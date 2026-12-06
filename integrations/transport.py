"""How a message reaches a tracker, a channel or a webhook (ADR 0015, sections 3 and 4).

Every request goes through the outbound guard (``core.netsafe``) to a host the integration
registered while it is configured. The answer decides what happens next: a success, a wait and
another try (the other side is busy or did not answer), or a refusal that only a person can fix.
A training organization never sends anything: its answers come from recordings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from core import netsafe

API = "integrations"
MAX_ANSWER = 256 * 1024
TIMEOUT = 30.0  # what Standard Webhooks suggests for a receiver to answer (R14.6)
MAX_RETRY_AFTER = 3600


@dataclass
class Answer:
    status: int
    body: bytes = b""
    headers: dict = field(default_factory=dict)

    def json(self):
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None


class SendError(Exception):
    def __init__(self, message: str, *, status: int | None = None):
        super().__init__(message[:300])
        self.status = status


class Retry(SendError):
    """The other side did not take it now: try again later, after ``retry_after`` if it said.
    ``slow_down``: it limits how fast the platform may send (a rate limit, or a time to come back),
    so the whole integration waits, not only this message (ADR 0015, section 5)."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        retry_after=None,
        slow_down: bool = False,
    ):
        super().__init__(message, status=status)
        self.retry_after = retry_after
        self.slow_down = slow_down


class Refused(SendError):
    """Trying again will not help. ``whole``: the integration itself needs an administrator (its
    token, its address or its permissions); otherwise only this message failed."""

    def __init__(self, message: str, *, status: int | None = None, whole: bool = False):
        super().__init__(message, status=status)
        self.whole = whole


def send(
    integration,
    method: str,
    url: str,
    *,
    payload=None,
    data: bytes | None = None,
    headers: dict | None = None,
    service: str = "",
    missing_is_whole: bool = True,
) -> Answer:
    """``method`` ``url`` for ``integration``, through the guard, judged by its answer."""
    body = data
    if body is None and payload is not None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sent_headers = {"Accept": "application/json"}
    if body is not None:
        sent_headers["Content-Type"] = "application/json"
    sent_headers.update(headers or {})
    service = service or integration.get_kind_display()
    if integration.organization.is_training:
        from .training import recorded_answer

        answer = recorded_answer(integration, method, url, body)
    else:
        _check_destination(integration, url)
        try:
            result = netsafe.api_request(
                API,
                method,
                url,
                body=body,
                headers=sent_headers,
                max_bytes=MAX_ANSWER,
                timeout=TIMEOUT,
            )
        except netsafe.UnsafeDestinationError as exc:
            raise Refused(f"The address is not allowed: {exc}", whole=True) from None
        except netsafe.FetchError:
            raise Retry(f"{service} did not answer.") from None
        answer = Answer(result.status, result.body, result.headers or {})
    return judge(answer, service=service, missing_is_whole=missing_is_whole)


def _check_destination(integration, url: str) -> None:
    """Every request of an integration goes to its own host, checked again now: the guard's list
    holds the hosts of every integration, and a verified domain can expire (section 3)."""
    from .services import destination

    expected, wrong = destination(integration)
    try:
        host, _ = netsafe.split_https_url(url)
    except netsafe.UnsafeDestinationError as exc:
        raise Refused(f"The address is not allowed: {exc}", whole=True) from None
    if expected is None or host != expected:
        raise Refused(wrong or f"{host} is not where this integration sends.", whole=True)


def judge(answer: Answer, *, service: str, missing_is_whole: bool = True) -> Answer:
    status = answer.status
    if 200 <= status < 300:
        return answer
    detail = _detail(answer)
    said = f"{service} answered {status}" + (f": {detail}" if detail else "")
    headers = {key.lower(): value for key, value in (answer.headers or {}).items()}
    rate_limited = status == 429 or (
        status == 403 and ("retry-after" in headers or headers.get("x-ratelimit-remaining") == "0")
    )
    if rate_limited or status >= 500:
        # A rate limit, a gateway under load or a time to come back: send more slowly (R14.6).
        asked = retry_after(headers)
        slow_down = rate_limited or status in (502, 503, 504) or asked is not None
        raise Retry(said, status=status, retry_after=asked, slow_down=slow_down)
    if 300 <= status < 400:
        raise Refused(f"{said}. Redirects are never followed: check the address.", whole=True)
    if status in (401, 403, 410) or (status == 404 and missing_is_whole):
        raise Refused(said, status=status, whole=True)
    raise Refused(said, status=status)


def retry_after(headers: dict) -> float | None:
    """Seconds the other side asked to wait (Retry-After, or GitHub's rate limit reset)."""
    value = str(headers.get("retry-after", "")).strip()
    seconds = None
    if value.isdigit():
        seconds = float(value)
    elif value:
        try:
            seconds = (parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds()
        except (TypeError, ValueError):
            seconds = None
    reset = str(headers.get("x-ratelimit-reset", "")).strip()
    if seconds is None and headers.get("x-ratelimit-remaining") == "0" and reset.isdigit():
        seconds = int(reset) - datetime.now(UTC).timestamp()
    if seconds is None:
        return None
    return min(max(seconds, 0.0), MAX_RETRY_AFTER)


_SPACES = re.compile(r"\s+")


def _detail(answer: Answer) -> str:
    """A short reason from the answer: GitHub's message, Jira's errors or Slack's error word."""
    data = answer.json()
    parts: list[str] = []
    if isinstance(data, dict):
        if isinstance(data.get("message"), str):
            parts.append(data["message"])
        if isinstance(data.get("errorMessages"), list):
            parts.extend(str(item) for item in data["errorMessages"][:2])
        if isinstance(data.get("errors"), dict):
            parts.extend(f"{key}: {value}" for key, value in list(data["errors"].items())[:2])
        if isinstance(data.get("error"), str):
            parts.append(data["error"])
    elif not data and answer.body:
        text = answer.body[:200].decode("utf-8", "replace")
        if "<" not in text:  # a word such as Slack's "invalid_payload", never an HTML page
            parts.append(text)
    return _SPACES.sub(" ", "; ".join(parts)).strip()[:150]
