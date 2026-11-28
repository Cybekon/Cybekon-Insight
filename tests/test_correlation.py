import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from src import correlation, database
from src.database import SecurityDB
from src.detector import DetectionEngine


NOW = datetime(2026, 11, 28, 12, 0, 0, 123456, tzinfo=timezone.utc)
WINDOW = timedelta(minutes=5)
ADDRESS = "192.0.2.10"
SSH = f"Failed password for alice from {ADDRESS} port 2200 ssh2"
INVALID_USER = f"Invalid user bob from {ADDRESS} port 2201"
SQL_TARGET = "/search?q=union+select+example"
TRAVERSAL_TARGET = "/files/../example"


def web_line(target, timestamp="28/Nov/2026:13:00:00 +0100"):
    return f'{ADDRESS} - - [{timestamp}] "GET {target} HTTP/1.1" 200 42'


def detect(record):
    event = DetectionEngine().detect(record)
    assert event is not None
    return event


@pytest.mark.parametrize(
    ("record", "rule", "family", "log_source"),
    [
        (SSH, "ssh_failed_password", "ssh_authentication", "openssh"),
        (INVALID_USER, "invalid_user", "ssh_authentication", "openssh"),
        (web_line(SQL_TARGET), "sql_injection_attempt", "web_sql_injection", "web_access"),
        (
            web_line(TRAVERSAL_TARGET),
            "directory_traversal",
            "web_directory_traversal",
            "web_access",
        ),
    ],
)
def test_structured_event_preserves_rule_address_and_evidence(record, rule, family, log_source):
    event = detect(record)

    assert (event.rule, event.family, event.ip, event.log_source, event.message) == (
        rule, family, ADDRESS, log_source, record,
    )


@pytest.mark.parametrize(
    ("record", "reported_time"),
    [
        (
            f"2026-11-28T14:30:00.123456+02:30 host sshd[1]: {SSH}",
            NOW,
        ),
        (f"2026-11-28T12:00:00Z host sshd[1]: {SSH}", NOW.replace(microsecond=0)),
        (f"2026-11-28T12:00:00.1Z host sshd[1]: {SSH}", NOW.replace(microsecond=100000)),
        (f"2026-11-28T12:00:00.123456789Z host sshd[1]: {SSH}", NOW),
        (web_line(SQL_TARGET), NOW.replace(microsecond=0)),
        (web_line(SQL_TARGET, "28/Nov/2026:07:00:00 -0500"), NOW.replace(microsecond=0)),
        (SSH, None),
        (f"Nov 28 12:00:00 host sshd[1]: {SSH}", None),
        (f"2026-11-28T12:00:00 host sshd[1]: {SSH}", None),
        (f"2026-02-30T12:00:00Z host sshd[1]: {SSH}", None),
        (f"2026-11-28T12:00:00+00:75 host sshd[1]: {SSH}", None),
        (f"2026-11-28T12:00:00-00:00 host sshd[1]: {SSH}", None),
        (web_line(SQL_TARGET, "28/Foo/2026:13:00:00 +0100"), None),
        (web_line(SQL_TARGET, "28/Nov/2026:13:00:00 +0160"), None),
        (web_line(SQL_TARGET, "28/Nov/2026:13:00:00 -0000"), None),
    ],
)
def test_event_time_is_utc_when_unambiguous_otherwise_missing(record, reported_time):
    event = detect(record)

    assert event.occurred_at == reported_time
    if reported_time is not None:
        assert event.occurred_at.tzinfo is timezone.utc
    assert event.message == record


def test_only_same_address_and_family_count_to_exact_threshold(tmp_path, monkeypatch):
    db = SecurityDB(tmp_path)
    clock = Mock(return_value=NOW)
    monkeypatch.setattr(correlation, "utc_now", clock)
    another_address = SSH.replace(ADDRESS, "192.0.2.11")
    cases = [
        (SSH, 1, False),
        (web_line(SQL_TARGET), 1, False),
        (web_line(TRAVERSAL_TARGET), 1, False),
        (another_address, 1, False),
        (INVALID_USER, 2, True),
        (SSH, 3, True),
    ]

    for record, count, reached in cases:
        decision = correlation.correlate(detect(record), 2, db.record_and_count)
        assert (decision.count, decision.reached) == (count, reached)

    assert clock.call_count == len(cases)


def test_ingestion_window_excludes_lower_bound_and_future_includes_upper_bound(
    tmp_path, monkeypatch
):
    db = SecurityDB(tmp_path)
    event = detect(SSH)
    tick = timedelta(microseconds=1)
    for ingested_at in (NOW - WINDOW - tick, NOW - WINDOW, NOW - WINDOW + tick, NOW, NOW + tick):
        db.record_and_count(event, ingested_at, ingested_at - WINDOW)

    monkeypatch.setattr(correlation, "utc_now", lambda: NOW)
    decision = correlation.correlate(event, 3, db.record_and_count)

    assert decision.count == 3
    assert decision.reached


def test_delayed_out_of_order_future_and_missing_reported_times_use_ingestion_clock(
    tmp_path, monkeypatch
):
    db = SecurityDB(tmp_path)
    monkeypatch.setattr(correlation, "utc_now", lambda: NOW)
    records = [
        f"2027-01-01T00:00:00Z host sshd[1]: {SSH}",
        f"2026-11-01T09:00:00+02:00 host sshd[1]: {SSH}",
        f"2026-11-20T09:00:00+01:00 host sshd[1]: {SSH}",
        SSH,
    ]
    for count, record in enumerate(records, 1):
        decision = correlation.correlate(detect(record), 4, db.record_and_count)
        assert decision.count == count

    with closing(sqlite3.connect(db.db_path)) as connection:
        observations = connection.execute(
            "SELECT timestamp, event_time, message FROM alerts ORDER BY id"
        ).fetchall()

    ingested = "2026-11-28 12:00:00.123456+00:00"
    assert observations == [
        (ingested, "2027-01-01 00:00:00.000000+00:00", records[0]),
        (ingested, "2026-11-01 07:00:00.000000+00:00", records[1]),
        (ingested, "2026-11-20 08:00:00.000000+00:00", records[2]),
        (ingested, None, records[3]),
    ]


def test_identical_log_text_counts_independently_even_if_seen_after_reopening(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(correlation, "utc_now", lambda: NOW)
    event = detect(SSH)
    first = SecurityDB(tmp_path)
    assert correlation.correlate(event, 2, first.record_and_count).count == 1
    reopened = SecurityDB(tmp_path)
    decision = correlation.correlate(event, 2, reopened.record_and_count)
    assert decision.reached

    with closing(sqlite3.connect(reopened.db_path)) as connection:
        rows = connection.execute("SELECT id, message FROM alerts ORDER BY id").fetchall()

    assert rows == [(1, SSH), (2, SSH)]


def test_existing_schema_upgrades_in_place_without_counting_legacy_rows(tmp_path):
    db_name = "legacy.db"
    db_path = tmp_path / db_name
    historical = [
        (30, "2026-11-28 11:59:59", "ssh_failed_password", ADDRESS, "historic record"),
        (31, "2026-11-28 12:00:00", "legacy_rule", ADDRESS, "another historic record"),
    ]
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.execute("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                rule_name TEXT,
                ip_address TEXT,
                message TEXT
            )
        """)
        connection.executemany("INSERT INTO alerts VALUES (?, ?, ?, ?, ?)", historical)

    db = SecurityDB(tmp_path, db_name)
    SecurityDB(tmp_path, db_name)
    event = detect(SSH)
    assert db.record_and_count(event, NOW, NOW - WINDOW) == 1

    with closing(sqlite3.connect(db_path)) as connection:
        observations = connection.execute(
            "SELECT id, timestamp, rule_name, ip_address, message, "
            "rule_family, log_source, event_time FROM alerts ORDER BY id"
        ).fetchall()
        plan = connection.execute(
            "EXPLAIN QUERY PLAN " + database._COUNT_CORRELATED,
            (event.ip, event.family, "2026-11-28 11:55:00", "2026-11-28 12:00:01"),
        ).fetchall()

    assert observations == [
        (*historical[0], None, None, None),
        (*historical[1], None, None, None),
        (32, "2026-11-28 12:00:00.123456+00:00", event.rule, ADDRESS, SSH,
         "ssh_authentication", "openssh", None),
    ]
    assert any("alerts_correlation_idx" in step[-1] for step in plan)


def test_failed_count_is_reported_and_rolls_back_insert(tmp_path, monkeypatch):
    db = SecurityDB(tmp_path)
    monkeypatch.setattr(database, "_COUNT_CORRELATED", "SELECT COUNT(*) FROM absent_table")

    with pytest.raises(sqlite3.OperationalError, match="absent_table"):
        db.record_and_count(detect(SSH), NOW, NOW - WINDOW)

    with closing(sqlite3.connect(db.db_path)) as connection:
        assert connection.execute("SELECT COUNT(*) FROM alerts").fetchone() == (0,)
