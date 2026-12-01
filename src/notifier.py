import json
import re
import ssl
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException, HTTPResponse, HTTPSConnection
from math import ceil

from src.correlation import utc_now
from src.events import RULE_FAMILIES
from src.notifications import (
    MAX_PROVIDER_PAUSE_SECONDS,
    MAX_PROVIDER_RETRY_SECONDS,
    NotificationPayload,
    TransportOutcome,
    TransportResult,
)


_HOST = "api.telegram.org"
_CONNECT_TIMEOUT = 5
_OPERATION_TIMEOUT = 5
_MAX_RESPONSE_BYTES = 16 * 1024
_MAX_CHAT_ID = (1 << 52) - 1
_MAX_SQLITE_INT = (1 << 63) - 1
_RULE_FAMILIES = frozenset(RULE_FAMILIES.values())
_TOKEN = re.compile(r"[1-9][0-9]{0,19}:[A-Za-z0-9_-]{20,128}")
_CHAT_ID = re.compile(r"-?[1-9][0-9]{0,15}")
_OVERSIZED_POSITIVE_INTEGER = object()


def _client_context() -> ssl.SSLContext:
    # PROTOCOL_TLS_CLIENT verifies both the certificate and the hostname.
    # Load trusted roots without enabling SSLKEYLOGFILE support.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    return context


def _strict_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON member.")
    return result


def _reject_json_constant(_: str) -> None:
    raise ValueError("Invalid JSON constant.")


def _bounded_json_integer(token: str) -> object:
    if len(token.lstrip("-")) <= 19:
        return int(token)
    return None if token.startswith("-") else _OVERSIZED_POSITIVE_INTEGER


def _read_response(response: HTTPResponse) -> dict[str, object] | None:
    media_type = response.getheader("Content-Type", "").partition(";")[0].strip().lower()
    encoding = response.getheader("Content-Encoding", "").strip().lower()
    transfer_encoding = response.getheader("Transfer-Encoding", "").strip().lower()
    declared_length = response.getheader("Content-Length")
    length = response.length
    if (
        media_type != "application/json" or encoding not in ("", "identity")
        or transfer_encoding not in ("", "chunked")
        or (declared_length is not None and (
            transfer_encoding or not re.fullmatch(r"[0-9]+", declared_length.strip()) or length is None
        ))
        or (length is not None and not 0 <= length <= _MAX_RESPONSE_BYTES)
    ):
        return None
    raw = response.read(_MAX_RESPONSE_BYTES + 1)
    if len(raw) > _MAX_RESPONSE_BYTES or (length is not None and len(raw) != length):
        return None
    try:
        body = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_strict_object,
            parse_constant=_reject_json_constant, parse_int=_bounded_json_integer,
        )
    except (ValueError, RecursionError):
        return None
    return body if isinstance(body, dict) else None


def _header_delay(header: str, clock: Callable[[], datetime]) -> int:
    if re.fullmatch(r"[0-9]+", header):
        digits = header.lstrip("0")
        if len(digits) > len(str(MAX_PROVIDER_PAUSE_SECONDS)):
            return MAX_PROVIDER_PAUSE_SECONDS + 1
        return int(digits or "0")
    if not header or len(header) > 64:
        return 0
    try:
        retry_at = parsedate_to_datetime(header)
    except (ValueError, OverflowError):
        return 0
    if retry_at.tzinfo is None:
        retry_at = retry_at.replace(tzinfo=timezone.utc)
    return max(0, ceil((retry_at - clock()).total_seconds()))


def _retry_after(
    response: HTTPResponse, body: dict[str, object] | None, clock: Callable[[], datetime],
) -> TransportOutcome:
    delay = _header_delay(response.getheader("Retry-After", "").strip(), clock)
    if (
        body is not None and body.get("ok") is False
        and type(body.get("error_code")) is int and body["error_code"] == 429
    ):
        parameters = body.get("parameters")
        if isinstance(parameters, dict):
            requested = parameters.get("retry_after")
            if requested is _OVERSIZED_POSITIVE_INTEGER:
                delay = MAX_PROVIDER_PAUSE_SECONDS + 1
            elif type(requested) is int and requested > 0:
                delay = max(delay, requested)
    if delay > MAX_PROVIDER_RETRY_SECONDS:
        finite_pause = delay if delay <= MAX_PROVIDER_PAUSE_SECONDS else None
        return TransportOutcome(TransportResult.RETRY_AFTER_EXCEEDS_LIMIT, finite_pause)
    return TransportOutcome(TransportResult.RATE_LIMITED, delay or None)


def _rejection(status: int) -> TransportResult:
    if status in (401, 403):
        return TransportResult.AUTHENTICATION_FAILED
    if status == 408 or 500 <= status < 600:
        return TransportResult.UNCERTAIN
    return TransportResult.REJECTED


def _classify(
    response: HTTPResponse, chat_id: int, clock: Callable[[], datetime],
) -> TransportResult | TransportOutcome:
    status = response.status
    if status == 429:
        try:
            body = _read_response(response)
        except (OSError, HTTPException):
            body = None  # The HTTP status already establishes rejection.
        return _retry_after(response, body, clock)
    if 300 <= status < 600:
        return _rejection(status)
    if status != 200:
        return TransportResult.INVALID_RESPONSE

    body = _read_response(response)
    if body is None:
        return TransportResult.INVALID_RESPONSE
    if body.get("ok") is False:
        code = body.get("error_code")
        if type(code) is int and 400 <= code < 600:
            return _retry_after(response, body, clock) if code == 429 else _rejection(code)
    if body.get("ok") is True:
        result = body.get("result")
        if isinstance(result, dict):
            message_id, sent_at, chat = result.get("message_id"), result.get("date"), result.get("chat")
            if (
                type(message_id) is int and message_id > 0 and type(sent_at) is int and sent_at > 0
                and isinstance(chat, dict) and type(chat.get("id")) is int and chat["id"] == chat_id
            ):
                return TransportResult.ACCEPTED
    return TransportResult.INVALID_RESPONSE


def _message(payload: NotificationPayload) -> str:
    if not isinstance(payload, NotificationPayload):
        raise ValueError("Invalid notification payload.")
    if (
        type(payload.rule_family) is not str or payload.rule_family not in _RULE_FAMILIES
        or any(type(value) is not int or not 1 <= value <= _MAX_SQLITE_INT for value in (
            payload.notification_id, payload.observation_count, payload.window_seconds,
        ))
        or not isinstance(payload.ingested_at, datetime) or payload.ingested_at.utcoffset() is None
    ):
        raise ValueError("Invalid notification payload.")
    ingested_at = payload.ingested_at.astimezone(timezone.utc).isoformat()
    return (
        "Cybekon Insight suspicious activity\n"
        f"Notification: {payload.notification_id}\n"
        f"Rule family: {payload.rule_family}\n"
        f"Observations: {payload.observation_count} in {payload.window_seconds} seconds\n"
        f"Ingested at: {ingested_at}"
    )


class TelegramTransport:
    """Submit one plain-text notification to the fixed Telegram Bot API."""

    def __init__(self, token: str, chat_id: str, *, clock: Callable[[], datetime] = utc_now):
        if not isinstance(token, str) or not _TOKEN.fullmatch(token):
            raise ValueError("Invalid Telegram bot token configuration.")
        if not isinstance(chat_id, str) or not _CHAT_ID.fullmatch(chat_id) or abs(int(chat_id)) > _MAX_CHAT_ID:
            raise ValueError("Invalid Telegram chat identifier configuration.")
        self._target = f"/bot{token}/sendMessage"
        self._chat_id = int(chat_id)
        self._clock = clock

    def __call__(self, payload: NotificationPayload) -> TransportResult | TransportOutcome:
        try:
            text = _message(payload)
        except (TypeError, ValueError, OverflowError):
            return TransportResult.INVALID_PAYLOAD
        body = json.dumps({"chat_id": self._chat_id, "text": text}).encode("ascii")
        may_have_submitted = False
        try:
            with closing(HTTPSConnection(_HOST, 443, timeout=_CONNECT_TIMEOUT, context=_client_context())) as client:
                client.set_debuglevel(0)
                client.connect()
                if client.sock is None:
                    return TransportResult.UNAVAILABLE
                client.sock.settimeout(_OPERATION_TIMEOUT)

                # Once request() begins, a failing write can have reached Telegram.
                may_have_submitted = True
                client.request("POST", self._target, body=body, headers={"Content-Type": "application/json"})
                with closing(client.getresponse()) as response:
                    return _classify(response, self._chat_id, self._clock)
        except ssl.SSLError:
            return TransportResult.UNCERTAIN if may_have_submitted else TransportResult.TLS_FAILED
        except OSError:
            return TransportResult.UNCERTAIN if may_have_submitted else TransportResult.UNAVAILABLE
        except HTTPException:
            return TransportResult.INVALID_RESPONSE if may_have_submitted else TransportResult.UNAVAILABLE
        except Exception:
            return TransportResult.UNCERTAIN if may_have_submitted else TransportResult.UNAVAILABLE
