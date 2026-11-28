import os
import sqlite3
import stat
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest

from src import correlation, database, retention, sqlite_state
from src.checkpoints import Checkpoint, CheckpointError, Progress
from src.config import load_config
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.sqlite_state import StorageBusyError, StorageCommitError, StorageSchemaError


NOW = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
CUTOFF = NOW - timedelta(days=7)
WINDOW_START = NOW - timedelta(minutes=5)
EVENT = DetectionEngine().detect("Failed password for alice from 192.0.2.10 port 2200 ssh2")


def seed_checkpoint(db, tmp_path):
    first = Checkpoint(str(tmp_path / "synthetic.log"), "1:42:0", "a" * 32, 0, "b" * 64)
    current = Checkpoint(first.source, first.identity, first.generation, 80, "c" * 64)
    db.advance_checkpoint(Progress(None, first))
    return Progress(first, current)


def observations(db):
    with closing(sqlite3.connect(db.db_path)) as connection:
        return connection.execute("SELECT id, timestamp, message FROM alerts ORDER BY id").fetchall()


@pytest.fixture
def config_env(monkeypatch, tmp_path):
    monkeypatch.setenv("LOG_FILE_PATH", str(tmp_path / "synthetic.log"))
    monkeypatch.setenv("THRESHOLD", "2")
    monkeypatch.setenv("RESPONSE_MODE", "monitor")
    monkeypatch.delenv("EVENT_RETENTION_DAYS", raising=False)
    return monkeypatch


@pytest.mark.parametrize(("setting", "days"), [(None, 7), ("1", 1), ("365", 365), (" 30 ", 30)])
def test_valid_retention_configuration(config_env, setting, days):
    if setting is not None:
        config_env.setenv("EVENT_RETENTION_DAYS", setting)
    assert load_config()["retention_days"] == days


@pytest.mark.parametrize("setting", ["", "0", "-1", "366", "7.5", "off", "+1", "٧", "9" * 100])
def test_invalid_retention_configuration(config_env, setting):
    config_env.setenv("EVENT_RETENTION_DAYS", setting)
    with pytest.raises(ValueError, match="EVENT_RETENTION_DAYS"):
        load_config()


def test_retention_preserves_boundary_correlation_checkpoint_and_unrelated_data(tmp_path):
    db = SecurityDB(tmp_path)
    progress = seed_checkpoint(db, tmp_path)
    rows = [
        ("2026-11-21 11:59:59", "expired legacy"),
        ("2026-11-21 11:59:59.999999+00:00", "expired modern"),
        ("2026-11-21 12:00:00", "legacy at cutoff"),
        ("2026-11-21 12:00:00+00:00", "legacy UTC offset at cutoff"),
        ("2026-11-21 12:00:00.000000+00:00", "modern at cutoff"),
        ("2026-11-21 12:00:00.000001+00:00", "newer"),
        ("2027-01-01 00:00:00.000000+00:00", "future"),
        ("2020-02-30 12:00:00", "invalid calendar date"),
        ("2020-01-01 00:00:00+04:00", "unrecognized offset"),
        ("now", "unrecognized timestamp"),
        (None, "unknown timestamp"),
    ]
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.executemany("INSERT INTO alerts (timestamp, message) VALUES (?, ?)", rows)
        connection.execute("CREATE TABLE unrelated (data TEXT)")
        connection.execute("INSERT INTO unrelated VALUES ('preserve')")
    active_time = NOW - timedelta(minutes=1)
    assert db.record_and_count(EVENT, active_time, WINDOW_START) == 1

    assert db.purge_expired(CUTOFF) == 2
    assert db.load_checkpoint() == progress.previous
    assert [row[2] for row in observations(db)] == [row[1] for row in rows[2:]] + [EVENT.message]
    assert db.record_and_count(EVENT, NOW, WINDOW_START, progress=progress) == 2
    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("SELECT * FROM unrelated").fetchall() == [("preserve",)]
        assert connection.execute("PRAGMA user_version").fetchone() == (database.SCHEMA_VERSION,)


def test_retention_batches_oldest_first_and_uses_its_index(tmp_path):
    db = SecurityDB(tmp_path)
    size = retention.RETENTION_BATCH_SIZE
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.executemany(
            "INSERT INTO alerts (timestamp) VALUES (?)",
            [("2026-11-20 12:00:00",)] * (size + 2),
        )
        plan = connection.execute(
            "EXPLAIN QUERY PLAN " + database._SELECT_EXPIRED,
            ("2026-11-21 12:00:00.000000+00:00", size),
        ).fetchall()

    assert any("alerts_retention_idx" in step[-1] for step in plan)
    assert not any("TEMP B-TREE" in step[-1] for step in plan)
    assert db.purge_expired(CUTOFF) == size
    assert [row[0] for row in observations(db)] == [size + 1, size + 2]
    assert db.purge_expired(CUTOFF) == 2
    assert db.purge_expired(CUTOFF) == 0


def test_maintenance_paces_cleanup_and_uses_ingestion_clock(monkeypatch):
    ticks = Mock(side_effect=[0, 0, 0.9, 1, 1, 60.9, 61, 61])
    purge = Mock(side_effect=[retention.RETENTION_BATCH_SIZE, 1, 0])
    monkeypatch.setattr(retention, "monotonic", ticks)
    monkeypatch.setattr(correlation, "utc_now", lambda: NOW)
    maintenance = retention.RetentionMaintenance(7, purge)

    for count in (1, 1, 2, 2, 3):
        maintenance.run_if_due()
        assert purge.call_count == count
    assert [call.args for call in purge.call_args_list] == [(CUTOFF,)] * 3


@pytest.mark.parametrize("lock", ["writer", "reader"])
def test_actual_sqlite_lock_retries_once_without_duplicate(tmp_path, monkeypatch, lock):
    db = SecurityDB(tmp_path)
    progress = seed_checkpoint(db, tmp_path)
    monkeypatch.setattr(sqlite_state, "BUSY_TIMEOUT_SECONDS", 0.01)
    with closing(sqlite3.connect(db.db_path, timeout=0)) as holder:
        assert holder.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        if lock == "writer":
            holder.execute("BEGIN IMMEDIATE")
        else:
            holder.execute("BEGIN")
            holder.execute("SELECT count(*) FROM alerts").fetchone()
        sleep = Mock(side_effect=lambda _: holder.rollback())
        monkeypatch.setattr(sqlite_state, "sleep", sleep)
        assert db.record_and_count(EVENT, NOW, WINDOW_START, progress=progress) == 1

    sleep.assert_called_once_with(sqlite_state.RETRY_DELAYS[0])
    assert db.load_checkpoint() == progress.current
    assert len(observations(db)) == 1


def test_exhausted_lock_budget_preserves_checkpoint_for_restart(tmp_path, monkeypatch):
    db = SecurityDB(tmp_path)
    progress = seed_checkpoint(db, tmp_path)
    sleeps = Mock()
    monkeypatch.setattr(sqlite_state, "sleep", sleeps)
    monkeypatch.setattr(sqlite_state, "BUSY_TIMEOUT_SECONDS", 0.01)
    with closing(sqlite3.connect(db.db_path, timeout=0)) as holder:
        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(StorageBusyError, match="remained locked after 3 attempts"):
            db.record_and_count(EVENT, NOW, WINDOW_START, progress=progress)

    assert [call.args[0] for call in sleeps.call_args_list] == list(sqlite_state.RETRY_DELAYS)
    reopened = SecurityDB(tmp_path)
    assert reopened.load_checkpoint() == progress.previous
    assert observations(reopened) == []
    assert reopened.record_and_count(EVENT, NOW, WINDOW_START, progress=progress) == 1


def test_checkpoint_compare_and_swap_matches_the_complete_prior_checkpoint(tmp_path):
    db = SecurityDB(tmp_path)
    progress = seed_checkpoint(db, tmp_path)
    earlier = progress.previous
    assert earlier is not None
    replacement = replace(earlier, anchor="d" * 64)

    with pytest.raises(CheckpointError, match="checkpoint changed"):
        db.advance_checkpoint(Progress(None, replacement))
    db.advance_checkpoint(Progress(earlier, replacement))
    with pytest.raises(CheckpointError, match="checkpoint changed"):
        db.record_and_count(EVENT, NOW, WINDOW_START, progress=progress)

    assert db.load_checkpoint() == replacement
    assert observations(db) == []


def test_real_read_only_database_is_not_retried(tmp_path, monkeypatch):
    db = SecurityDB(tmp_path)
    progress = seed_checkpoint(db, tmp_path)
    monkeypatch.setattr(db, "_uri", Path(db.db_path).as_uri() + "?mode=ro")
    sleep = Mock()
    monkeypatch.setattr(sqlite_state, "sleep", sleep)

    with pytest.raises(sqlite3.OperationalError) as failure:
        db.record_and_count(EVENT, NOW, WINDOW_START, progress=progress)

    assert "permissions" in sqlite_state.storage_diagnostic(failure.value)
    sleep.assert_not_called()
    assert observations(db) == []
    assert db.load_checkpoint() == progress.previous


class CommitFault:
    def __init__(self, connection, *, after_commit):
        self._connection = connection
        self._after_commit = after_commit
        self.closed = False

    def __getattr__(self, name):
        return getattr(self._connection, name)

    def commit(self):
        if self._after_commit:
            self._connection.commit()
            raise sqlite3.OperationalError("database is locked")
        raise sqlite3.OperationalError("database or disk is full")

    def close(self):
        self.closed = True
        self._connection.close()


@pytest.mark.parametrize("after_commit", [False, True])
def test_commit_failures_close_connection_and_never_retry_uncertain_outcomes(
    tmp_path, monkeypatch, after_commit
):
    db = SecurityDB(tmp_path)
    progress = seed_checkpoint(db, tmp_path)
    real_connect = sqlite3.connect
    opened = []
    sleep = Mock()
    monkeypatch.setattr(sqlite_state, "sleep", sleep)

    def connect(*args, **kwargs):
        connection = CommitFault(real_connect(*args, **kwargs), after_commit=after_commit)
        opened.append(connection)
        return connection

    with monkeypatch.context() as patches:
        patches.setattr(sqlite3, "connect", connect)
        expected = StorageCommitError if after_commit else sqlite3.OperationalError
        with pytest.raises(expected) as failure:
            db.record_and_count(EVENT, NOW, WINDOW_START, progress=progress)

    assert len(opened) == 1 and opened[0].closed
    sleep.assert_not_called()
    restarted = SecurityDB(tmp_path)
    if after_commit:
        assert "could not confirm the commit outcome" in sqlite_state.storage_diagnostic(failure.value)
        assert restarted.load_checkpoint() == progress.current
        with pytest.raises(CheckpointError, match="checkpoint changed"):
            restarted.record_and_count(EVENT, NOW, WINDOW_START, progress=progress)
    else:
        assert "storage is full" in sqlite_state.storage_diagnostic(failure.value)
        assert restarted.load_checkpoint() == progress.previous
        assert observations(restarted) == []
        assert restarted.record_and_count(EVENT, NOW, WINDOW_START, progress=progress) == 1
    assert len(observations(restarted)) == 1


def test_cyb_0006_version_zero_migration_preserves_observation_and_checkpoint(tmp_path):
    db = SecurityDB(tmp_path)
    progress = seed_checkpoint(db, tmp_path)
    db.record_and_count(EVENT, NOW, WINDOW_START, progress=progress)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("DROP INDEX alerts_retention_idx")
        connection.execute("PRAGMA user_version = 0")
    historical = observations(db)

    reopened = SecurityDB(tmp_path)
    assert reopened.load_checkpoint() == progress.current
    assert observations(reopened) == historical
    with closing(sqlite3.connect(reopened.db_path)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (database.SCHEMA_VERSION,)


def test_released_datetime_schema_migrates_and_expires_supported_utc_format(tmp_path):
    path = tmp_path / "released.db"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                rule_name TEXT,
                ip_address TEXT,
                message TEXT
            )
        """)
        connection.execute(
            "INSERT INTO alerts (timestamp, message) VALUES (?, ?)",
            ("2026-11-20 12:00:00+00:00", "synthetic historical"),
        )
    db = SecurityDB(tmp_path, path.name)
    assert observations(db) == [(1, "2026-11-20 12:00:00+00:00", "synthetic historical")]
    assert db.purge_expired(CUTOFF) == 1
    assert observations(SecurityDB(tmp_path, path.name)) == []


def test_unsupported_schema_and_corrupt_database_are_preserved(tmp_path):
    db = SecurityDB(tmp_path, "newer.db")
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("PRAGMA user_version = 72")
    path = Path(db.db_path)
    baseline = path.read_bytes()

    with pytest.raises(StorageSchemaError, match="Unsupported SQLite schema version 72"):
        SecurityDB(tmp_path, path.name)
    assert path.read_bytes() == baseline

    corrupt = tmp_path / "corrupt.db"
    original = b"synthetic damaged SQLite input\n" * 10
    corrupt.write_bytes(original)
    with pytest.raises(sqlite3.DatabaseError) as failure:
        SecurityDB(tmp_path, corrupt.name)
    assert "Preserve it" in sqlite_state.storage_diagnostic(failure.value)
    assert corrupt.read_bytes() == original


def test_unrecognized_unversioned_database_is_left_unchanged(tmp_path):
    path = tmp_path / "other.db"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("CREATE TABLE unrelated (notes TEXT)")
        connection.execute("INSERT INTO unrelated VALUES ('synthetic')")
    original = path.read_bytes()

    with pytest.raises(StorageSchemaError, match="unrecognized monitor schema"):
        SecurityDB(tmp_path, path.name)
    assert path.read_bytes() == original


def test_failed_legacy_migration_rolls_back_schema_changes_and_preserves_rows(
    tmp_path, monkeypatch
):
    path = tmp_path / "legacy.db"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                rule_name TEXT,
                ip_address TEXT,
                message TEXT
            )
        """)
        connection.execute("INSERT INTO alerts (message) VALUES ('synthetic legacy')")
    with monkeypatch.context() as patches:
        patches.setattr(database, "_RETENTION_KEY", "unavailable_expiration_key")
        with pytest.raises(sqlite3.OperationalError, match="unavailable_expiration_key"):
            SecurityDB(tmp_path, path.name)
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone() == (0,)
        assert [row[1] for row in connection.execute("PRAGMA table_info(alerts)")] == [
            "id", "timestamp", "rule_name", "ip_address", "message",
        ]

    db = SecurityDB(tmp_path, path.name)
    assert observations(db) == [(1, None, "synthetic legacy")]


def test_missing_database_and_orphan_journal_are_not_replaced(tmp_path):
    db = SecurityDB(tmp_path)
    path = Path(db.db_path)
    path.unlink()
    with pytest.raises(sqlite3.OperationalError):
        db.load_checkpoint()
    assert not path.exists()

    journal = path.with_name(path.name + "-journal")
    journal.write_bytes(b"synthetic orphan journal")
    with pytest.raises(StorageSchemaError, match="sidecars exist"):
        SecurityDB(tmp_path)
    assert not path.exists()
    assert journal.read_bytes() == b"synthetic orphan journal"


def test_existing_empty_database_is_not_reinitialized(tmp_path):
    path = tmp_path / "empty.db"
    path.touch()

    with pytest.raises(StorageSchemaError, match="database is empty"):
        SecurityDB(tmp_path, path.name)

    assert path.read_bytes() == b""


def test_private_posix_creation_and_regular_state_paths(tmp_path):
    folder = tmp_path / "private"
    db = SecurityDB(folder)
    path = Path(db.db_path)
    if os.name == "posix":
        assert stat.S_IMODE(folder.stat().st_mode) & 0o077 == 0
        assert stat.S_IMODE(path.stat().st_mode) & 0o077 == 0
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("INSERT INTO alerts (message) VALUES ('synthetic')")
            journal = folder / (path.name + "-journal")
            assert stat.S_IMODE(journal.stat().st_mode) & 0o077 == 0

    with pytest.raises(StorageSchemaError, match="regular filename"):
        SecurityDB(folder, "../unrelated.db")
    link = folder / "linked.db"
    os.link(path, link)
    with pytest.raises(StorageSchemaError, match="without links"):
        SecurityDB(folder, link.name)
