import os


def load_config():
    log_path = os.getenv("LOG_FILE_PATH", "").strip()
    threshold_raw = os.getenv("THRESHOLD", "5").strip()
    response_mode = os.getenv("RESPONSE_MODE", "monitor").strip()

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

    return {
        "log_path": log_path,
        "threshold": threshold,
        "response_mode": response_mode,
    }
