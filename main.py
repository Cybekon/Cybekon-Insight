import sqlite3
from contextlib import closing
from functools import partial

from dotenv import load_dotenv

from src.blocker import simulate_block
from src.config import load_config
from src.correlation import WINDOW_MINUTES, correlate
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.monitor import tail_file
from src.retention import RetentionMaintenance
from src.sqlite_state import storage_diagnostic


def main() -> int:
    try:
        config = load_config()
    except ValueError as error:
        print(f"[CONFIG ERROR] {error}")
        return 2

    log_path = config["log_path"]
    threshold = config["threshold"]
    response_mode = config["response_mode"]

    print(f"Log file: {log_path}")
    print(
        f"Suspicious activity threshold: {threshold} events per rule family "
        f"in {WINDOW_MINUTES} minutes"
    )
    print(f"Response mode: {response_mode}")

    engine = DetectionEngine()

    try:
        db = SecurityDB()
        saved = db.load_checkpoint()
        maintenance = RetentionMaintenance(config["retention_days"], db.purge_expired)
        maintenance.run_if_due()
        with closing(tail_file(
            log_path, saved, db.advance_checkpoint, on_idle=maintenance.run_if_due,
        )) as records:
            for record in records:
                maintenance.run_if_due()
                event = engine.detect(record.text)
                if event is None:
                    db.advance_checkpoint(record.progress)
                    continue

                record_event = partial(db.record_and_count, progress=record.progress)
                decision = correlate(event, threshold, record_event)
                ip = event.ip
                print(
                    f"[DETECTOR] Suspicious events for {ip}: "
                    f"{decision.count}/{decision.threshold} ({event.family})"
                )

                if not decision.reached:
                    continue

                print(
                    f"[ALERT] Suspicious activity threshold reached for {ip}. "
                    f"Rule family: {event.family}."
                )
                if response_mode == "monitor":
                    print("[RESPONSE] Monitoring only. Firewall action skipped.")
                elif simulate_block(ip) == "simulated":
                    print(f"[RESPONSE] Simulated block for {ip}. No firewall rule was applied.")
                else:
                    print(f"[RESPONSE] Simulation unsuccessful for {ip}. Invalid IP address.")
    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")
    except sqlite3.Error as error:
        print(f"\n[STORAGE ERROR] Monitoring stopped: {storage_diagnostic(error)}")
        return 1
    except PermissionError as error:
        print(f"\n[ERROR] Monitoring stopped: {error}")
        print("Check that the monitoring account can read the log and write its local state.")
        return 1
    except Exception as error:
        print(f"\n[ERROR] Monitoring stopped: {error}")
        return 1

    return 0


if __name__ == "__main__":
    load_dotenv()
    raise SystemExit(main())
