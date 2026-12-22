import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from src import management_publication as publication
from src.database import SecurityDB
from src.events import DetectionEvent
from src.management_state import ManagementState
from src.publication_guard import MARKER, writer
from src.response_policy import ResponseMode, ResponsePolicy


pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux process locks.")
_NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
_MARKER = "sensitive synthetic raw value"
_EVENT = DetectionEvent("ssh_failed_password", "192.0.2.10", _MARKER, "openssh", None)
_PROBE = """
import json
import os
import sqlite3
import sys
from pathlib import Path
from src.management_ipc import StateUnavailable
from src.management_publication import PublishedState

state = PublishedState(Path(sys.argv[1]), os.geteuid(), os.getegid())
try:
    with state.authorize() as current:
        result = {
            "health": state.health(),
            "overview": state.overview(),
            "dashboard": state.dashboard_overview(),
            "pages": {
                name: state.page(name, limit=1, before_id=None, filters=filters)
                for name, filters in {
                    "observations": {"rule_family": "ssh_authentication"},
                    "decisions": {},
                    "notifications": {},
                }.items()
            },
        }
        if len(sys.argv) > 2:
            print("ready", flush=True)
            input()
        current()
        print(json.dumps(result), flush=True)
except (OSError, sqlite3.Error, StateUnavailable):
    print("unavailable", flush=True)
"""


@pytest.fixture
def paths(tmp_path, monkeypatch):
    output = tmp_path / "output"
    output.mkdir()
    output.chmod(0o2750)
    # pytest's isolated temporary ancestors need not model installed ownership.
    monkeypatch.setattr(publication, "_directory", lambda *_: None)
    monkeypatch.setattr(publication, "_CAPTURE_NS", 500_000_000)
    probe = "from src import management_publication as p; p._directory = lambda *_: None\n" + _PROBE
    return tmp_path / "raw", output, probe


def _read(paths):
    _, output, probe = paths
    return subprocess.check_output(
        [sys.executable, "-B", "-c", probe, str(output)], text=True, timeout=5,
    ).strip()


def _record(db):
    db.record_observation(
        _EVENT, _NOW, _NOW - timedelta(minutes=5),
        notification_threshold=1, response_threshold=1, response_policy=ResponsePolicy(ResponseMode.MONITOR),
    )


def test_projection_and_fencing_across_processes(paths):
    import json

    raw, output, probe = paths
    session = publication.PublicationWriter(raw, output, os.getegid())
    with session.supervise():
        db = SecurityDB(raw)
        _record(db)
        source = ManagementState(raw)
        session.publish_if_due()
        result = json.loads(_read(paths))
        assert result["health"] == source.health()
        assert result["overview"] == source.overview()
        assert result["dashboard"] == source.dashboard_overview()
        for name, page in result["pages"].items():
            filters = {"rule_family": "ssh_authentication"} if name == "observations" else {}
            assert page == source.page(name, limit=1, before_id=None, filters=filters)
        assert _MARKER.encode() not in (output / "publication.sqlite").read_bytes()

        with subprocess.Popen(
            [sys.executable, "-B", "-c", probe, str(output), "pause"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        ) as process:
            assert process.stdout.readline().strip() == "ready"
            _record(db)
            assert process.communicate("\n", timeout=5)[0].strip() == "unavailable"
        assert json.loads(_read(paths))["overview"] == result["overview"]
        session._next = 0
        session.publish_if_due()
        assert json.loads(_read(paths))["overview"] == source.overview()
        assert db.purge_expired(_NOW + timedelta(days=1)) == 2
        assert _read(paths) == "unavailable"
        session._next = 0
        session.publish_if_due()
        assert json.loads(_read(paths))["dashboard"] == source.dashboard_overview()
    assert _read(paths) == "unavailable"


def test_expiry_external_writer_failure_and_restart(paths, monkeypatch):
    raw, output, _ = paths
    session = publication.PublicationWriter(raw, output, os.getegid())
    with session.supervise():
        db = SecurityDB(raw)
        other = raw.with_name("other-source")
        with pytest.raises(BlockingIOError), publication.PublicationWriter(other, output, os.getegid()).supervise():
            pytest.fail("A second publisher acquired the directory.")
        assert not other.exists()
        session.publish_if_due()
        assert _read(paths) != "unavailable"
        token = writer.set(None)
        try:
            with pytest.raises(sqlite3.OperationalError, match="supervised"):
                _record(db)
        finally:
            writer.reset(token)
        assert _read(paths) != "unavailable"

        tick = publication._tick
        monkeypatch.setattr(publication, "_tick", lambda: tick() - publication._AGE_NS - 1)
        session._next = 0
        session.publish_if_due()
        assert _read(paths) == "unavailable"
        monkeypatch.setattr(publication, "_tick", tick)
    with publication.PublicationWriter(raw, output, os.getegid()).supervise():
        SecurityDB(raw)
        assert _read(paths) == "unavailable"


def test_missing_writer_marker_revokes_grant(paths):
    raw, output, _ = paths
    session = publication.PublicationWriter(raw, output, os.getegid())
    with session.supervise():
        db = SecurityDB(raw)
        session.publish_if_due()
        assert _read(paths) != "unavailable"
        (raw / MARKER).unlink()
        with pytest.raises(sqlite3.OperationalError, match="marker disappeared"):
            _record(db)
        assert _read(paths) == "unavailable"


def test_notification_maintenance_replaces_an_existing_projected_row(paths):
    import json

    raw, output, _ = paths
    with (session := publication.PublicationWriter(raw, output, os.getegid())).supervise():
        db = SecurityDB(raw)
        _record(db)
        session.publish_if_due()
        assert json.loads(_read(paths))["pages"]["notifications"]["items"][0]["state"] == "pending"
        assert db.notifications.maintain(_NOW + timedelta(days=8))[0] == 1
        assert _read(paths) == "unavailable"
        session._next = 0
        session.publish_if_due()
        expected = ManagementState(raw).page("notifications", limit=1, before_id=None, filters={})
        assert json.loads(_read(paths))["pages"]["notifications"] == expected
