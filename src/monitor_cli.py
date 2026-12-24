import argparse
import errno
import os
import signal
import sqlite3
import sys
from collections.abc import Callable
from contextlib import closing
from pathlib import Path

from .checkpoints import CheckpointError
from .config import absolute_state_directory, load_config
from .correlation import WINDOW_MINUTES, ingestion_window
from .database import SecurityDB
from .detector import DetectionEngine
from .log_files import LogSourceError
from .monitor import tail_file
from .response_evidence import EvidenceDisposition, SimulationOutcome
from .response_policy import DecisionReason
from .retention import RetentionMaintenance
from .sqlite_state import storage_diagnostic


def main(
    *, state_dir: Path | None = None, stop_requested: Callable[[], bool] = lambda: False,
    publish: Callable[[], None] | None = None,
    idle_wait: Callable[[float], None] | None = None,
    prepare_publication: Callable[[Path], bool] | None = None,
) -> int:
    try:
        config = load_config(require_absolute_log=state_dir is not None)
    except ValueError as error:
        print(f"[CONFIG ERROR] {error}")
        return 2
    if stop_requested():
        print("Monitoring stopped by request.")
        return 0

    log_path = config["log_path"]
    threshold = config["threshold"]
    response_mode = config["response_mode"]
    response_policy = config["response_policy"]
    notification_mode = config["notification_mode"]
    notification_threshold = threshold if notification_mode == "queue" else None

    print("[MONITOR] Initializing local state.", flush=True)
    print(
        f"Suspicious activity threshold: {threshold} events per rule family "
        f"in {WINDOW_MINUTES} minutes"
    )
    print(f"Response mode: {response_mode}")
    print(f"Notification mode: {notification_mode}")

    engine = DetectionEngine()

    try:
        if prepare_publication is None:
            db = SecurityDB(state_dir if state_dir is not None else "db")
        else:
            if not prepare_publication(Path(log_path)):
                return 2
            db = SecurityDB(state_dir, allow_migration=False)
        saved = db.load_checkpoint()
        maintenance = RetentionMaintenance(config["retention_days"], db.purge_expired)
        response_degraded = None

        def maintain() -> None:
            maintenance.run_if_due()
            db.response_maintenance.run_if_due()
            if db.notifications.maintain_if_due():
                db.notifications.report_monitor_health(notification_mode)
            if publish is not None:
                publish()

        maintain()
        with closing(tail_file(
            log_path, saved, db.advance_checkpoint, on_idle=maintain,
            stop_requested=stop_requested,
            idle_wait=idle_wait,
        )) as records:
            for record in records:
                if stop_requested():
                    break
                maintain()
                event = engine.detect(record.text)
                if event is None:
                    db.advance_checkpoint(record.progress)
                    continue

                ingested_at, window_start = ingestion_window()
                observation = db.record_observation(
                    event, ingested_at, window_start, progress=record.progress,
                    notification_threshold=notification_threshold,
                    response_threshold=threshold, response_policy=response_policy,
                )
                ip = event.ip
                print(
                    f"[DETECTOR] Suspicious events for {ip}: "
                    f"{observation.count}/{threshold} ({event.family})"
                )

                response = observation.response
                if response is None:
                    continue

                print(
                    f"[ALERT] Suspicious activity threshold reached for {ip}. "
                    f"Rule family: {event.family}."
                )
                if response.disposition is EvidenceDisposition.REPEAT:
                    continue
                if response.decision is None:
                    if response.disposition is not response_degraded:
                        print(f"[RESPONSE] Degraded: local decision evidence unavailable "
                              f"({response.disposition.value}).")
                        response_degraded = response.disposition
                    continue

                response_degraded = None
                if response.outcome is SimulationOutcome.SIMULATED:
                    print(f"[RESPONSE] Simulated block for {response.decision.address}. "
                          "No firewall rule was applied.")
                elif response.outcome is SimulationOutcome.FAILED:
                    print("[RESPONSE] Simulation unsuccessful (simulation_failed).")
                elif response.decision.reason is DecisionReason.MONITOR_ONLY:
                    print("[RESPONSE] Monitoring only. Firewall action skipped.")
                else:
                    print(f"[RESPONSE] Withheld ({response.decision.reason.value}).")
    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")
        return 0
    except sqlite3.Error as error:
        print(f"\n[STORAGE ERROR] Monitoring stopped: {storage_diagnostic(error)}")
        return 1
    except PermissionError:
        print("\n[ERROR] Monitoring stopped: log or local state access denied.")
        print("Check that the monitoring account can read the log and write its local state.")
        return 1
    except (CheckpointError, LogSourceError) as error:
        print(f"\n[ERROR] Monitoring stopped: {error}")
        return 1
    except OSError as error:
        if error.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)):
            print("\n[STORAGE ERROR] Monitoring stopped: filesystem space or quota exhausted.")
        else:
            detail = f" (OS error {error.errno})" if error.errno is not None else ""
            print(f"\n[ERROR] Monitoring stopped: log or local state I/O failed{detail}.")
        return 1
    except Exception:
        print("\n[ERROR] Monitoring stopped: unexpected application failure.")
        return 1

    if stop_requested():
        print("\nMonitoring stopped by request.")
    return 0


def run_with_shutdown(start: Callable[[Callable[[], bool]], int]) -> int:
    stopping = False

    def request_stop(_signum, _frame):
        nonlocal stopping
        stopping = True

    previous = signal.signal(signal.SIGTERM, request_stop) if sys.platform == "linux" else None
    try:
        return start(lambda: stopping)
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Monitor a local security log.", allow_abbrev=False)
    parser.add_argument("--state-dir", required=True, type=absolute_state_directory)
    parser.add_argument("--publication-dir", type=absolute_state_directory)
    parser.add_argument("--reader-user")
    parser.add_argument("--api-user")
    parser.add_argument("--reader-socket", type=Path)
    parser.add_argument("--coordination-socket", type=Path)
    parser.add_argument("--durable-publication", action="store_true")
    parser.add_argument("--handoff-ticket", type=Path)
    parser.add_argument("--handoff-relay", type=Path)
    parser.add_argument("--handoff-peer-user")
    args = parser.parse_args(argv)
    publication_options = (args.publication_dir, args.reader_user, args.api_user,
                           args.reader_socket, args.coordination_socket)
    if any(publication_options) and not all(publication_options):
        parser.error("Provide all Lane B publication and coordination options together.")

    handoff_options = (args.handoff_ticket, args.handoff_relay, args.handoff_peer_user)
    if args.durable_publication and not all(publication_options):
        parser.error("Durable publication requires Lane B options.")
    if any(value is not None for value in handoff_options) and (
            not args.durable_publication or any(value is None for value in handoff_options)):
        parser.error("Handoff requires durable publication and all relay options.")

    def monitor(stopping) -> int:
        if args.publication_dir is None:
            return main(state_dir=args.state_dir, stop_requested=stopping)
        if sys.platform != "linux" or os.geteuid() == 0:
            parser.error("Lane B publication requires an unprivileged Linux monitor.")
        import pwd

        from .management_coordination import ReplyCoordinator
        from .management_ipc import StateUnavailable, valid_socket_path
        from .management_publication import PublicationWriter, _tick

        try:
            reader = pwd.getpwnam(args.reader_user)
            api = pwd.getpwnam(args.api_user)
            if (len({0, os.geteuid(), reader.pw_uid, api.pw_uid}) != 4
                    or len({0, os.getegid(), reader.pw_gid, api.pw_gid}) != 4
                    or {reader.pw_gid, api.pw_gid}.intersection(os.getgroups())
                    or not valid_socket_path(args.reader_socket) or not valid_socket_path(args.coordination_socket)
                    or args.reader_socket == args.coordination_socket):
                raise ValueError("Invalid Lane B identities or socket paths.")
            publication = PublicationWriter(args.state_dir, args.publication_dir, reader.pw_gid,
                                            allow_initial=not args.durable_publication)
            prepare_publication = None
            if args.handoff_ticket is not None:
                from .management_handoff import _exists, handoff
                from .management_handoff_broker import Fenced, consume_over_relay, load_ticket

                peer_uid = pwd.getpwnam(args.handoff_peer_user).pw_uid
                if (peer_uid in (0, os.geteuid(), reader.pw_uid, api.pw_uid)
                        or not valid_socket_path(args.handoff_relay)
                        or args.handoff_relay in (args.reader_socket, args.coordination_socket)):
                    raise ValueError("Invalid handoff relay identity or address.")

                def prepare_publication(log_path: Path) -> bool:
                    def quiescent() -> bool:
                        return (not stopping() and not _exists(args.reader_socket)
                                and not _exists(args.coordination_socket))

                    try:
                        handoff(publication, log_path, load_ticket(args.handoff_ticket),
                                lambda request: consume_over_relay(
                                    args.handoff_relay, peer_uid, request),
                                quiescent)
                    except (Fenced, StateUnavailable, CheckpointError, OSError, ValueError, sqlite3.Error):
                        print("[HANDOFF] Publication remains fenced. Check host approval status.",
                              file=sys.stderr, flush=True)
                        return False
                    print("[HANDOFF] Publication grant acquired.", flush=True)
                    return True
            coordinator = ReplyCoordinator(
                args.coordination_socket, args.reader_socket, (api.pw_uid, api.pw_gid),
                (reader.pw_uid, reader.pw_gid), publication.expires_at, _tick,
            )

            def publish() -> None:
                publication.publish_if_due()
                coordinator.service()

            with publication.supervise(), closing(coordinator):
                return main(state_dir=args.state_dir, stop_requested=stopping,
                            publish=publish, idle_wait=coordinator.wait,
                            prepare_publication=prepare_publication)
        except (KeyError, OSError, ValueError):
            print("[CONFIG ERROR] Cannot supervise the Lane B publication.", file=sys.stderr)
            return 2

    return run_with_shutdown(monitor)
