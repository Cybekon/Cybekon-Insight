import re
from dataclasses import dataclass
from datetime import datetime, timezone

from src.addresses import canonical_address


_SSH_ENVELOPE = re.compile(
    r"(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]{1,2} "
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}|"
    r"(?P<timestamp>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})?)) "
    r"\S+ sshd(?:-session)?(?:\[[0-9]+\])?: (?P<message>[^\r\n]+)"
)
_SSH_MESSAGE = re.compile(
    r"(?:(?P<failed>Failed password) for (?:invalid user )?|"
    r"(?P<accepted>Accepted (?:password|publickey)) for |"
    r"(?P<invalid_user>Invalid user) )"
    r"\S+ from (?P<source>\S+)"
    r"(?: port (?P<port>[0-9]{1,5})(?: ssh2(?:: [^\r\n]+)?)?)?"
    r"(?: \[preauth\])?"
)

_QUOTED_FIELD = r'"(?:[^"\\\r\n]|\\[^\r\n])*"'
_MONTH_NUMBERS = {
    month: number
    for number, month in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)
}
_ACCESS_RECORD = re.compile(
    r"(?P<source>\S+) \S+ \S+ "
    r"\[(?P<day>[0-9]{2})/(?P<month>[A-Za-z]{3})/(?P<year>[0-9]{4}):"
    r"(?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2}) (?P<offset>[+-][0-9]{4})\] "
    r"""["][!#$%&'*+\-.^_\x60|~0-9A-Za-z]+ (?P<target>/[^\s"\x00-\x1f\x7f]*) """
    r'HTTP/[0-9]+(?:\.[0-9]+)?" [1-5][0-9]{2} (?:[0-9]+|-)'
    rf"(?: {_QUOTED_FIELD} {_QUOTED_FIELD})?"
)


@dataclass(frozen=True)
class SSHRecord:
    source: str
    action: str
    occurred_at: datetime | None = None


@dataclass(frozen=True)
class WebRequest:
    source: str
    target: str
    occurred_at: datetime | None = None


def _utc_log_time(timestamp: str | None) -> datetime | None:
    if timestamp is None:
        return None
    if timestamp.endswith("Z"):
        timestamp = timestamp[:-1] + "+00:00"

    offset = timestamp[-6:]
    if offset[0] not in "+-" or offset[3] != ":" or offset == "-00:00":
        return None
    if int(offset[1:3]) >= 24 or int(offset[4:]) >= 60:
        return None
    wall_time, separator, fraction = timestamp[:-6].partition(".")
    if separator:
        wall_time += "." + fraction[:6].ljust(6, "0")
    try:
        return datetime.fromisoformat(wall_time + offset).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _web_log_time(match: re.Match[str]) -> datetime | None:
    month = _MONTH_NUMBERS.get(match["month"].title())
    if month is None:
        return None
    offset = match["offset"]
    timestamp = (
        f"{match['year']}-{month:02d}-{match['day']}T{match['clock']}"
        f"{offset[:3]}:{offset[3:]}"
    )
    return _utc_log_time(timestamp)


def parse_ssh(line: str) -> SSHRecord | None:
    envelope = _SSH_ENVELOPE.fullmatch(line)
    message = envelope["message"] if envelope else line
    match = _SSH_MESSAGE.fullmatch(message)
    if match is None:
        return None

    port = match["port"]
    if port is None and match["invalid_user"] is None:
        return None
    if port is not None and not 1 <= int(port) <= 65535:
        return None

    source = canonical_address(match["source"])
    if source is None:
        return None
    action = match["failed"] or match["accepted"] or match["invalid_user"]
    timestamp = envelope["timestamp"] if envelope else None
    return SSHRecord(source, action, _utc_log_time(timestamp))


def parse_web(line: str) -> WebRequest | None:
    match = _ACCESS_RECORD.fullmatch(line)
    if match is None:
        return None
    source = canonical_address(match["source"])
    if source is None:
        return None
    return WebRequest(source, match["target"], _web_log_time(match))
