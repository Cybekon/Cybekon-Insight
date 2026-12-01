import argparse
import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

from src.correlation import utc_now
from src.database import SCHEMA_VERSION
from src.delivery_lock import DeliveryBusyError, DeliveryLockError
from src.notification_store import NotificationStore
from src.provider_control import HoldControlError, valid_hold_id
from src.sqlite_state import prepare_state, storage_diagnostic


class _ControlParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        super().error("Invalid notification control arguments. See --help.")


def main(argv: list[str] | None = None) -> int:
    parser = _ControlParser(description="Manage local notification holds while delivery is stopped.")
    parser.add_argument("--state-dir", required=True, type=Path, help="Directory of the existing state database")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("status", help="Inspect provider pauses, holds and attempted state")
    commands.add_parser("recover", help="Record abandoned attempts as uncertain")
    release = commands.add_parser("release-hold", help="Release an inspected operator hold")
    release.add_argument("--hold-id", required=True)
    release.add_argument("--confirm-provider-clear", action="store_true", required=True)
    args = parser.parse_args(argv)
    if args.action == "release-hold" and not valid_hold_id(args.hold_id):
        parser.error("A valid local hold identifier is required.")

    try:
        path = prepare_state(args.state_dir, "security_events.db", create=False)
        store = NotificationStore(path, read_only=args.action == "status")
        store.validate_control_schema(SCHEMA_VERSION)
        now = utc_now()
        if args.action == "status":
            provider, attempted = store.operator_status(now)
            print(json.dumps({**asdict(provider), "attempted_intent": attempted}, sort_keys=True))
            return 1 if provider.invalid else 0
        if args.action == "recover":
            print(f"Recovered abandoned attempts: {store.recover_interrupted(now)}")
        else:
            result = store.release_operator_hold(
                now, args.hold_id, confirm_provider_clear=args.confirm_provider_clear,
            )
            print(json.dumps(asdict(result), sort_keys=True))
        return 0
    except (DeliveryBusyError, DeliveryLockError, HoldControlError) as error:
        print(str(error))
    except sqlite3.Error as error:
        print(storage_diagnostic(error))
    except OSError:
        print("The existing local state database could not be opened safely.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
