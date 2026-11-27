import re
from urllib.parse import parse_qsl, unquote

from src.log_parser import parse_ssh, parse_web


_SSH_RULES = {
    "Failed password": "ssh_failed_password",
    "Invalid user": "invalid_user",
}
_SQL_INDICATOR = re.compile(
    r"\bunion\s+(?:all\s+)?select\b|\bor\s+'1'\s*=\s*'1'", re.IGNORECASE
)
_TRAVERSAL_INDICATOR = re.compile(
    r"(?:^|/)\.\.(?:/|$)|/etc/(?:passwd|shadow)(?:/|$)", re.IGNORECASE
)


def _web_rule(target: str) -> str | None:
    path, _, query = target.partition("?")
    fields = [unquote(path)]
    fields.extend(value for _, value in parse_qsl(query))
    if any(_SQL_INDICATOR.search(field) for field in fields):
        return "sql_injection_attempt"
    if any(_TRAVERSAL_INDICATOR.search(field.replace("\\", "/")) for field in fields):
        return "directory_traversal"
    return None


class DetectionEngine:
    def analyze(self, line: str | None) -> dict[str, str] | None:
        """Return evidence for a suspicious record in a supported layout."""
        if not line:
            return None
        message = line.rstrip("\r\n")
        record = message.strip(" \t")

        ssh = parse_ssh(record)
        if ssh is not None:
            rule = _SSH_RULES.get(ssh.action)
            source = ssh.source
        else:
            request = parse_web(record)
            if request is None:
                return None
            rule = _web_rule(request.target)
            source = request.source

        if rule is None:
            return None
        return {"rule": rule, "ip": source, "message": message}
