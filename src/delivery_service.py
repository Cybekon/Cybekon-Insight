import argparse
import os
from pathlib import Path
from threading import Event

from .config import absolute_state_directory
from .database import open_notification_state
from .delivery_supervisor import run_supervised_delivery
from .notifications import Transport


def _run_owner(state_dir: Path | None, stop: Event, transport: Transport | None) -> int:
    if transport is None:
        print("Notification delivery is disabled.", flush=True)
        return 0
    # Trusted Python callers can supply a fake for integration verification.
    # The shipped executable never selects a transport.
    if state_dir is None or not state_dir.is_absolute():
        raise ValueError("Delivery requires an absolute state directory.")
    run_supervised_delivery(open_notification_state(state_dir), transport, stop)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the local notification delivery mode.",
                                     allow_abbrev=False)
    parser.add_argument("--state-dir", type=absolute_state_directory,
                        help="Absolute monitor state directory (unused in disabled mode)")
    args = parser.parse_args(argv)
    if os.getenv("NOTIFICATION_PROVIDER", "disabled").strip() != "disabled":
        print("[CONFIG ERROR] NOTIFICATION_PROVIDER must be disabled. Live delivery is unavailable.")
        return 2
    return _run_owner(args.state_dir, Event(), None)
