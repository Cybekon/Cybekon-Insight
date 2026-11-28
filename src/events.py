from dataclasses import dataclass
from datetime import datetime
from typing import Literal


RULE_FAMILIES = {
    "ssh_failed_password": "ssh_authentication",
    "invalid_user": "ssh_authentication",
    "sql_injection_attempt": "web_sql_injection",
    "directory_traversal": "web_directory_traversal",
}


@dataclass(frozen=True)
class DetectionEvent:
    """A suspicious log observation with an optional reported occurrence time."""

    rule: str
    ip: str
    message: str
    log_source: Literal["openssh", "web_access"]
    occurred_at: datetime | None

    @property
    def family(self) -> str:
        return RULE_FAMILIES[self.rule]
