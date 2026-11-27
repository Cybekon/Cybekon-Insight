import re
from dataclasses import dataclass

from src.addresses import canonical_address


_SSH_ENVELOPE = re.compile(
    r"(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]{1,2} "
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}|"
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})) "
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
_ACCESS_RECORD = re.compile(
    r"(?P<source>\S+) \S+ \S+ "
    r"\[[0-9]{2}/[A-Za-z]{3}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}\] "
    r"""["][!#$%&'*+\-.^_\x60|~0-9A-Za-z]+ (?P<target>/[^\s"\x00-\x1f\x7f]*) """
    r'HTTP/[0-9]+(?:\.[0-9]+)?" [1-5][0-9]{2} (?:[0-9]+|-)'
    rf"(?: {_QUOTED_FIELD} {_QUOTED_FIELD})?"
)


@dataclass(frozen=True)
class SSHRecord:
    source: str
    action: str


@dataclass(frozen=True)
class WebRequest:
    source: str
    target: str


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
    return SSHRecord(source, action)


def parse_web(line: str) -> WebRequest | None:
    match = _ACCESS_RECORD.fullmatch(line)
    if match is None:
        return None
    source = canonical_address(match["source"])
    if source is None:
        return None
    return WebRequest(source, match["target"])
