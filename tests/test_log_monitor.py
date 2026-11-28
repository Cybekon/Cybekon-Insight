import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from src import database, monitor
from src.checkpoints import CheckpointError
from src.database import SecurityDB
from src.detector import DetectionEngine


SSH = "Failed password for alice from 192.0.2.10 port 2200 ssh2"
NOW = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)


@pytest.fixture
def log_store(tmp_path):
    path = tmp_path / "synthetic.log"
    path.touch()
    return path, SecurityDB(tmp_path)


def append(path, data):
    with path.open("ab") as stream:
        stream.write(data)


def polls(monkeypatch, *actions):
    remaining = iter(actions)

    def sleep(interval):
        assert interval > 0
        action = next(remaining, None)
        if action is None:
            raise KeyboardInterrupt
        action()

    monkeypatch.setattr(monitor, "time", SimpleNamespace(sleep=sleep))


def follow(path, db):
    return closing(monitor.tail_file(str(path), db.load_checkpoint(), db.advance_checkpoint))


def consume(records, db):
    record = next(records)
    db.advance_checkpoint(record.progress)
    return record


def save_event(db, record):
    event = DetectionEngine().detect(record.text)
    assert event is not None
    return db.record_and_count(
        event, NOW, NOW - timedelta(minutes=5), progress=record.progress
    )


def test_first_run_skips_existing_data_and_restarts_from_durable_eof(
    log_store, monkeypatch, capsys
):
    path, db = log_store
    historical = b"already present\n"
    path.write_bytes(historical)
    polls(monkeypatch)
    with follow(path, db) as records, pytest.raises(KeyboardInterrupt):
        next(records)

    initial = db.load_checkpoint()
    assert initial.offset == len(historical)
    append(path, b"first\nsecond\r\n")
    with follow(path, db) as records:
        first = consume(records, db)
        second = consume(records, db)

    assert first.text == "first"
    assert second.text == "second"
    assert second.progress.current.generation == initial.generation
    assert db.load_checkpoint().offset == path.stat().st_size
    assert "Resumed" in capsys.readouterr().out


def test_first_open_skips_preexisting_fragment_continuation_after_restart(
    log_store, monkeypatch, capsys
):
    path, db = log_store
    path.write_bytes(b"old incomplete")
    polls(monkeypatch)
    with follow(path, db) as records, pytest.raises(KeyboardInterrupt):
        next(records)

    assert db.load_checkpoint().skip_fragment
    append(path, b" tail\nfresh\n")
    with follow(path, db) as records:
        assert consume(records, db).text is None
        assert consume(records, db).text == "fresh"

    assert not db.load_checkpoint().skip_fragment
    assert "continuation of a pre-existing partial record" in capsys.readouterr().out


def test_waits_for_complete_record_and_preserves_utf8_split_across_polls(
    log_store, monkeypatch, capsys
):
    path, db = log_store

    def extend(data):
        assert db.load_checkpoint().offset == 0
        append(path, data)

    polls(
        monkeypatch,
        lambda: extend(b"caf\xc3"),
        lambda: extend(b"\xa9\r"),
        lambda: extend(b"\ninvalid \xff\n"),
    )
    with follow(path, db) as records:
        assert consume(records, db).text == "café"
        assert consume(records, db).text == "invalid \ufffd"

    assert "Replaced invalid UTF-8" in capsys.readouterr().out


def test_rename_and_create_drains_old_file_before_switching(
    log_store, monkeypatch, capsys
):
    path, db = log_store
    rotated = path.with_suffix(".log.1")

    def rotate():
        path.rename(rotated)
        append(rotated, b"unread from old file\nincomplete from old file")
        path.write_bytes(b"first from new file\n")

    polls(monkeypatch, lambda: append(path, b"first from old file\n"), rotate)
    with follow(path, db) as records:
        initial = consume(records, db)
        old_unread = consume(records, db)
        new = consume(records, db)

    assert initial.text == "first from old file"
    assert old_unread.text == "unread from old file"
    assert old_unread.progress.current.generation == initial.progress.current.generation
    assert new.text == "first from new file"
    assert new.progress.current.identity != old_unread.progress.current.identity
    assert new.progress.current.generation != old_unread.progress.current.generation
    output = capsys.readouterr().out
    assert "Discarded an incomplete record at rotation" in output
    assert "Following replacement log from byte zero" in output


def test_same_size_replacement_starts_a_distinct_generation(log_store, monkeypatch):
    path, db = log_store
    replacement = path.with_name("replacement.tmp")
    replacement.write_bytes(b"new\n")
    def publish():
        if os.name == "nt":
            # Windows' os.replace cannot overwrite an open destination.
            path.rename(path.with_suffix(".log.old"))
        replacement.replace(path)

    polls(monkeypatch, lambda: append(path, b"old\n"), publish)
    with follow(path, db) as records:
        old = consume(records, db)
        new = consume(records, db)

    assert [old.text, new.text] == ["old", "new"]
    assert old.progress.current.offset == new.progress.current.offset
    assert old.progress.current.identity != new.progress.current.identity


def test_restart_reads_replacement_from_zero_when_previous_file_is_gone(
    log_store, monkeypatch, capsys
):
    path, db = log_store
    polls(monkeypatch, lambda: append(path, b"old\n"))
    with follow(path, db) as records:
        old = consume(records, db)

    replacement = path.with_name("replacement.tmp")
    replacement.write_bytes(b"new\n")
    replacement.replace(path)

    with follow(path, db) as records:
        new = consume(records, db)

    assert new.text == "new"
    assert new.progress.current.identity != old.progress.current.identity
    assert "stale or its file is unavailable" in capsys.readouterr().out


def test_missing_path_keeps_old_descriptor_and_follows_reappearance(
    log_store, monkeypatch, capsys
):
    path, db = log_store
    hidden = path.with_name("temporarily-moved")

    def disappear():
        path.rename(hidden)
        append(hidden, b"while absent\n")

    def reappear():
        hidden.rename(path)
        append(path, b"after return\n")

    polls(monkeypatch, disappear, reappear)
    with follow(path, db) as records:
        absent = consume(records, db)
        returned = consume(records, db)
        with pytest.raises(KeyboardInterrupt):
            next(records)

    assert [absent.text, returned.text] == ["while absent", "after return"]
    assert absent.progress.current.generation == returned.progress.current.generation
    output = capsys.readouterr().out
    assert "keeping the previous file open" in output
    assert "Configured log path reappeared" in output


def test_waits_for_initial_path_without_claiming_readiness(log_store, monkeypatch, capsys):
    path, db = log_store
    path.unlink()

    def appear():
        assert db.load_checkpoint() is None
        assert "Monitoring " not in capsys.readouterr().out
        path.write_bytes(b"pre-existing when first opened\n")

    polls(monkeypatch, appear, lambda: append(path, b"new\n"))
    with follow(path, db) as records:
        assert consume(records, db).text == "new"

    assert "Monitoring " in capsys.readouterr().out


@pytest.mark.parametrize("replacement", [b"x\n", b"larger after rewriting\n"])
def test_truncation_and_rapid_regrowth_reset_same_file_identity(
    log_store, monkeypatch, capsys, replacement
):
    path, db = log_store
    polls(monkeypatch, lambda: append(path, b"old line\n"), lambda: path.write_bytes(replacement))
    with follow(path, db) as records:
        old = consume(records, db)
        new = consume(records, db)

    assert new.text == replacement.rstrip(b"\n").decode()
    assert old.progress.current.identity == new.progress.current.identity
    assert old.progress.current.generation != new.progress.current.generation
    assert "truncation or rewrite detected" in capsys.readouterr().out


def test_truncation_discards_pending_fragment_without_joining_replacement_bytes(
    log_store, monkeypatch, capsys
):
    path, db = log_store

    def rewrite():
        assert db.load_checkpoint().offset == 0
        path.write_bytes(b"new content\n")

    polls(monkeypatch, lambda: append(path, b"old part"), rewrite)
    with follow(path, db) as records:
        assert consume(records, db).text == "new content"

    assert "Discarded an incomplete record after truncation" in capsys.readouterr().out


def test_resume_recovers_unread_rotated_sibling_before_reading_replacement(
    log_store, monkeypatch, capsys
):
    path, db = log_store
    polls(monkeypatch, lambda: append(path, b"committed\nunread\n"))
    with follow(path, db) as records:
        initial = consume(records, db)

    path.rename(path.with_suffix(".log.1"))
    path.write_bytes(b"new\n")
    with follow(path, db) as records:
        old_unread = consume(records, db)
        new = consume(records, db)

    assert [old_unread.text, new.text] == ["unread", "new"]
    assert old_unread.progress.current.generation == initial.progress.current.generation
    assert new.progress.current.generation != initial.progress.current.generation
    assert "Recovering the previous generation" in capsys.readouterr().out


def test_anchor_mismatch_makes_same_identity_checkpoint_stale(
    log_store, monkeypatch, capsys
):
    path, db = log_store
    polls(monkeypatch, lambda: append(path, b"old\n"))
    with follow(path, db) as records:
        old = consume(records, db)

    path.write_bytes(b"new content\n")
    with follow(path, db) as records:
        new = consume(records, db)

    assert new.text == "new content"
    assert new.progress.current.identity == old.progress.current.identity
    assert new.progress.current.generation != old.progress.current.generation
    assert "Previous checkpoint is stale" in capsys.readouterr().out


def test_changing_source_uses_one_checkpoint_slot_and_fresh_start(
    log_store, monkeypatch
):
    first_path, db = log_store
    new_path = first_path.with_name("alternate.log")
    new_path.write_bytes(b"history on alternate source\n")

    polls(monkeypatch, lambda: append(first_path, b"first source\n"))
    with follow(first_path, db) as records:
        first = consume(records, db)

    polls(monkeypatch, lambda: append(new_path, b"second source\n"))
    with follow(new_path, db) as records:
        second = consume(records, db)

    assert second.text == "second source"
    assert first.progress.current.source != second.progress.current.source
    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("SELECT count(*) FROM log_checkpoint").fetchone() == (1,)


@pytest.mark.parametrize(
    "mutation",
    [
        "version = 2",
        "byte_offset = -1",
        "anchor = 'invalid'",
        "skip_fragment = 2",
    ],
)
def test_invalid_checkpoint_fails_explicitly(log_store, monkeypatch, mutation):
    path, db = log_store
    polls(monkeypatch)
    with follow(path, db) as records, pytest.raises(KeyboardInterrupt):
        next(records)
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute(f"UPDATE log_checkpoint SET {mutation}")

    with pytest.raises(CheckpointError, match="checkpoint"):
        db.load_checkpoint()


def test_limit_discards_only_whole_oversized_record_and_resumes_at_next_line(
    log_store, monkeypatch, capsys
):
    path, db = log_store
    monkeypatch.setattr(monitor, "MAX_RECORD_BYTES", 16)
    monkeypatch.setattr(monitor, "_READ_BYTES", 8)

    def finish():
        assert db.load_checkpoint().offset == 0
        append(path, b"\n" + b"b" * 15 + b"\nfollowing\n")

    polls(monkeypatch, lambda: append(path, b"a" * 40), finish)
    with follow(path, db) as records:
        oversized = consume(records, db)
        at_limit = consume(records, db)
        following = consume(records, db)

    assert oversized.text is None
    assert oversized.progress.current.offset == 41
    assert at_limit.text == "b" * 15
    assert following.text == "following"
    assert capsys.readouterr().out.count("exceeding 16 bytes") == 1


def test_benign_progress_and_replay_protection_keep_identical_events_separate(
    log_store, monkeypatch
):
    path, db = log_store
    polls(monkeypatch, lambda: append(path, f"{SSH}\nbenign\n{SSH}\n".encode()))
    with follow(path, db) as records:
        first = next(records)
        assert save_event(db, first) == 1
        assert consume(records, db).text == "benign"

    with pytest.raises(CheckpointError, match="checkpoint changed"):
        save_event(db, first)

    with follow(path, db) as records:
        repeated = next(records)
        assert repeated.text == first.text
        assert save_event(db, repeated) == 2
        with pytest.raises(KeyboardInterrupt):
            next(records)

    assert db.load_checkpoint().offset == path.stat().st_size
    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("SELECT message FROM alerts ORDER BY id").fetchall() == [
            (SSH,), (SSH,),
        ]


@pytest.mark.parametrize("fault", ["observation", "count", "checkpoint"])
def test_failed_atomic_commit_leaves_record_available_for_restart(
    log_store, monkeypatch, fault
):
    path, db = log_store
    polls(monkeypatch, lambda: append(path, f"{SSH}\n".encode()))
    with follow(path, db) as records:
        record = next(records)
        before = db.load_checkpoint()
        assert before.offset == 0

        if fault == "count":
            condition = None
        elif fault == "observation":
            condition = "BEFORE INSERT ON alerts"
        else:
            condition = "BEFORE UPDATE ON log_checkpoint"

        if condition is not None:
            with closing(sqlite3.connect(db.db_path)) as connection, connection:
                connection.execute(
                    f"CREATE TRIGGER fail_write {condition} "
                    "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END"
                )

        with monkeypatch.context() as changes:
            if fault == "count":
                changes.setattr(database, "_COUNT_CORRELATED", "SELECT * FROM absent_table")
            with pytest.raises(sqlite3.Error):
                save_event(db, record)

        assert db.load_checkpoint() == before
        with closing(sqlite3.connect(db.db_path)) as connection, connection:
            assert connection.execute("SELECT count(*) FROM alerts").fetchone() == (0,)
            connection.execute("DROP TRIGGER IF EXISTS fail_write")

    with follow(path, db) as records:
        resumed = next(records)
        assert resumed == record
        assert save_event(db, resumed) == 1

    assert db.load_checkpoint().offset == path.stat().st_size


def test_upgrade_from_cyb_0005_preserves_existing_correlation(log_store):
    _, db = log_store
    event = DetectionEngine().detect(SSH)
    assert db.record_and_count(event, NOW, NOW - timedelta(minutes=5)) == 1
    with closing(sqlite3.connect(db.db_path)) as connection, connection:
        connection.execute("DROP TABLE log_checkpoint")
        connection.execute("DROP INDEX alerts_retention_idx")
        connection.execute("PRAGMA user_version = 0")

    reopened = SecurityDB(db.db_folder)
    assert reopened.load_checkpoint() is None
    assert reopened.record_and_count(event, NOW, NOW - timedelta(minutes=5)) == 2


def test_shutdown_closes_handle_and_leaves_unprocessed_record_uncommitted(
    log_store, monkeypatch
):
    path, db = log_store
    opened = []
    actual_open = monitor.open_log

    def track(log_path):
        stream = actual_open(log_path)
        opened.append(stream)
        return stream

    monkeypatch.setattr(monitor, "open_log", track)
    polls(monkeypatch, lambda: append(path, b"uncommitted\nlast partial"))
    with follow(path, db) as records:
        assert next(records).text == "uncommitted"

    assert db.load_checkpoint().offset == 0
    assert opened and all(stream.closed for stream in opened)
    with follow(path, db) as records:
        assert consume(records, db).text == "uncommitted"
        with pytest.raises(KeyboardInterrupt):
            next(records)

    assert db.load_checkpoint().offset == len(b"uncommitted\n")
    assert all(stream.closed for stream in opened)


def test_regular_file_policy_rejects_special_input_without_waiting(log_store):
    path, db = log_store
    path.unlink()
    if hasattr(os, "mkfifo"):
        os.mkfifo(path)
    else:
        path.mkdir()

    with follow(path, db) as records, pytest.raises(OSError, match="regular file"):
        next(records)

    assert db.load_checkpoint() is None


def test_rotation_reports_reopen_permission_failure_and_closes_old_file(
    log_store, monkeypatch
):
    path, db = log_store
    opened = []
    actual_open = monitor.open_log

    def deny_reopen(log_path):
        if opened:
            raise PermissionError("synthetic denial while reopening")
        stream = actual_open(log_path)
        opened.append(stream)
        return stream

    def rotate():
        path.rename(path.with_suffix(".log.1"))
        path.write_bytes(b"new\n")

    monkeypatch.setattr(monitor, "open_log", deny_reopen)
    polls(monkeypatch, rotate)
    with follow(path, db) as records, pytest.raises(PermissionError, match="reopening"):
        next(records)

    assert opened[0].closed
    assert db.load_checkpoint().offset == 0
