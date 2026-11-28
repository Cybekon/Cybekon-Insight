"""Bounded Linux benchmark for the monitor pipeline and local SQLite state."""

import argparse
import json
import os
import platform
import shutil
import sqlite3
import sys
from contextlib import closing, redirect_stdout
from datetime import datetime, timezone
from functools import partial
from math import ceil
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from src.correlation import correlate
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.monitor import tail_file
from src.retention import RETENTION_BATCH_SIZE, RetentionMaintenance


WORKLOADS = {
    "idle": (0, 0),
    "benign": (800, 20),
    "mixed": (800, 2),
    "suspicious": (800, 1),
    "burst": (1600, 2),
    "sustained": (12_000, 2),
}
IDLE_SECONDS = 2.0
BATCH_LINES = 100
DEADLINE_SECONDS = 20.0
SUSTAINED_SECONDS = 60
SUSTAINED_BATCH_INTERVAL = 0.5
MIN_FREE_BYTES = 64 * 1024 * 1024


class WorkloadComplete(Exception):
    pass


def rss_kib() -> int:
    pages = int(Path("/proc/self/statm").read_text().split()[1])
    return pages * os.sysconf("SC_PAGE_SIZE") // 1024


def p95(samples: list[float], scale: int) -> float | None:
    if not samples:
        return None
    return round(sorted(samples)[ceil(len(samples) * 0.95) - 1] * scale, 3)


def append(path: Path, records: list[bytes]) -> None:
    with path.open("ab") as file:
        file.write(b"".join(records))


def retention_sample(db: SecurityDB) -> float:
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.executemany(
            "INSERT INTO alerts (timestamp, message) VALUES (?, ?)",
            [("2000-01-01 00:00:00", "synthetic expired observation")] * RETENTION_BATCH_SIZE,
        )
    start = perf_counter()
    deleted = db.purge_expired(datetime(2026, 1, 1, tzinfo=timezone.utc))
    if deleted != RETENTION_BATCH_SIZE:
        raise RuntimeError("Retention sample was incomplete.")
    return round((perf_counter() - start) * 1000, 3)


def benchmark(workload: str, directory: Path) -> dict:
    total, suspicious_every = WORKLOADS[workload]
    sustained = workload == "sustained"
    deadline = SUSTAINED_SECONDS + DEADLINE_SECONDS if sustained else DEADLINE_SECONDS
    expected_alerts = []
    lines = []
    for index in range(total):
        suspicious = index % suspicious_every == 0
        action = "Failed password" if suspicious else "Accepted password"
        line = f"{action} for sample from 192.0.2.10 port 2200 ssh2: benchmark-{index:04d}"
        lines.append(line.encode("ascii") + b"\n")
        if suspicious:
            expected_alerts.append((line,))

    path = directory / "synthetic.log"
    path.touch()
    db = SecurityDB(directory / "state")
    database_path = Path(db.db_path)
    database_before = database_path.stat().st_size
    engine = DetectionEngine()
    checkpoint_times = []
    detection_times = []
    observation_times = []
    lag_times = []
    appended_at = []
    generations = set()
    processed = 0
    rss_samples = []
    next_rss_sample = SUSTAINED_SECONDS // 2

    def advance(progress):
        started = perf_counter()
        db.advance_checkpoint(progress)
        checkpoint_times.append(perf_counter() - started)

    def feed():
        nonlocal next_rss_sample
        elapsed = perf_counter() - start
        if elapsed > deadline:
            raise RuntimeError("Benchmark time limit exceeded.")
        maintenance.run_if_due()
        if total == 0:
            if elapsed >= IDLE_SECONDS:
                raise WorkloadComplete
            return
        first = len(appended_at)
        if sustained:
            if elapsed >= next_rss_sample:
                rss_samples.append(rss_kib())
                next_rss_sample += 1
            if elapsed < first // BATCH_LINES * SUSTAINED_BATCH_INTERVAL:
                return
        if first == total:
            raise WorkloadComplete
        end = total if workload == "burst" else min(first + BATCH_LINES, total)
        if workload == "mixed" and first == total // 2:
            rolled = path.with_name("synthetic.log.1")
            path.rename(rolled)
            append(rolled, lines[first:first + 25])
            append(path, lines[first + 25:end])
        else:
            append(path, lines[first:end])
        appended_at.extend([perf_counter()] * (end - first))

    maintenance = RetentionMaintenance(7, db.purge_expired)
    start = perf_counter()
    cpu_start = process_time()
    maintenance.run_if_due()
    try:
        with closing(tail_file(str(path), None, advance, on_idle=feed)) as records:
            for record in records:
                if perf_counter() - start > deadline:
                    raise RuntimeError("Benchmark time limit exceeded.")
                maintenance.run_if_due()
                if (
                    processed >= total or record.text is None
                    or record.text.encode("ascii") + b"\n" != lines[processed]
                ):
                    raise RuntimeError("Unexpected, reordered or missing benchmark record.")
                started = perf_counter()
                event = engine.detect(record.text)
                detection_times.append(perf_counter() - started)
                if event is None:
                    advance(record.progress)
                else:
                    started = perf_counter()
                    correlate(event, 5, partial(db.record_and_count, progress=record.progress))
                    observation_times.append(perf_counter() - started)
                lag_times.append(perf_counter() - appended_at[processed])
                generations.add(record.progress.current.generation)
                processed += 1
    except WorkloadComplete:
        pass

    elapsed = perf_counter() - start
    cpu = process_time() - cpu_start
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    resident = rss_kib()
    growth = database_path.stat().st_size - database_before
    with closing(sqlite3.connect(db.db_path)) as connection:
        stored = connection.execute("SELECT message FROM alerts ORDER BY id").fetchall()
    checkpoint = db.load_checkpoint()
    if (
        processed != total or stored != expected_alerts or checkpoint is None
        or checkpoint.offset != path.stat().st_size
        or (workload == "mixed" and len(generations) != 2)
    ):
        raise RuntimeError("Benchmark completeness verification failed.")
    schedule_slip_ms = None
    if sustained:
        final_batch_due = start + (total // BATCH_LINES - 1) * SUSTAINED_BATCH_INTERVAL
        schedule_slip_ms = round((appended_at[-1] - final_batch_due) * 1000, 3)
    return {
        "workload": workload,
        "records": processed,
        "observations": len(stored),
        "file_generations": len(generations),
        "seconds": round(elapsed, 3),
        "cpu_percent_one_core": round(100 * cpu / elapsed, 2),
        "rss_end_kib": resident,
        "peak_rss_kib": peak,
        "second_half_rss_median_kib": median(rss_samples) if rss_samples else None,
        "last_batch_schedule_slip_ms": schedule_slip_ms,
        "records_per_second": round(processed / elapsed, 1),
        "detect_p95_us": p95(detection_times, 1_000_000),
        "observation_commit_p95_ms": p95(observation_times, 1000),
        "checkpoint_only_p95_ms": p95(checkpoint_times, 1000) if total else None,
        "append_to_commit_p95_ms": p95(lag_times, 1000),
        "database_growth_bytes": growth,
        "retention_500_ms": retention_sample(db),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workload", choices=WORKLOADS)
    parser.add_argument("--directory", type=Path, help="Parent directory for temporary benchmark state.")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Run this benchmark on Linux or Ubuntu WSL2.")
    if args.directory is not None and not args.directory.is_dir():
        parser.error("The benchmark parent directory must already exist.")
    with TemporaryDirectory(prefix="cybekon-benchmark-", dir=args.directory) as temporary:
        directory = Path(temporary)
        free_before = shutil.disk_usage(directory).free
        if free_before < MIN_FREE_BYTES:
            parser.error("The benchmark needs at least 64 MiB of free space.")
        with open(os.devnull, "w") as sink, redirect_stdout(sink):
            result = benchmark(args.workload, directory)
        free_after = shutil.disk_usage(directory).free
    print(json.dumps({
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "kernel": platform.release(),
        "free_before_bytes": free_before,
        "free_after_bytes": free_after,
        **result,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
