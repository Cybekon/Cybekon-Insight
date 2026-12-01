import os
import re

from src.retention import DEFAULT_RETENTION_DAYS, MAX_RETENTION_DAYS


def load_config():
    log_path = os.getenv("LOG_FILE_PATH", "").strip()
    threshold_raw = os.getenv("THRESHOLD", "5").strip()
    response_mode = os.getenv("RESPONSE_MODE", "monitor").strip()
    retention_raw = os.getenv("EVENT_RETENTION_DAYS", str(DEFAULT_RETENTION_DAYS)).strip()
    notification_mode = os.getenv("NOTIFICATION_MODE", "disabled").strip()

    if not log_path:
        raise ValueError(
            "LOG_FILE_PATH is missing. Set it in your .env file."
        )

    try:
        threshold = int(threshold_raw)
    except ValueError:
        raise ValueError("THRESHOLD must be a valid integer.") from None

    if threshold < 1:
        raise ValueError(
            "THRESHOLD must be greater than zero."
        )

    if response_mode not in ("monitor", "simulate"):
        raise ValueError("RESPONSE_MODE must be monitor or simulate.")

    if not re.fullmatch(r"[0-9]{1,3}", retention_raw) or not 1 <= int(retention_raw) <= MAX_RETENTION_DAYS:
        raise ValueError(f"EVENT_RETENTION_DAYS must be a whole number from 1 to {MAX_RETENTION_DAYS}.")

    if notification_mode not in ("disabled", "queue"):
        raise ValueError("NOTIFICATION_MODE must be disabled or queue.")

    return {
        "log_path": log_path,
        "threshold": threshold,
        "response_mode": response_mode,
        "retention_days": int(retention_raw),
        "notification_mode": notification_mode,
    }
