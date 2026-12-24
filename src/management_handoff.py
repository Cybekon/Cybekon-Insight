"""Reconcile and adopt a retained publication under monitor custody."""
import hashlib
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from secrets import token_hex
from tempfile import mkdtemp

from .checkpoints import Checkpoint
from .database import validate_current_schema
from .management_ipc import MAX_ROW_ID, StateUnavailable
from .management_publication import (
    _AGE_NS, _AUTHORITY, _CAPTURE_NS, _INITIAL_LIMIT, _LAYOUT, _MAX_PAGES, _NAME, _PAGE_SIZE,
    PublicationWriter, _read_generation, _tick,
)
from .management_state import _FEEDS
from .monitor import checkpoint_matches
from .publication_guard import writer as current_writer

from .management_handoff_broker import Fenced, binding, sync_directory

_SOURCE_CAP = 256 * 1024 * 1024
CHECKPOINT = ("slot", "source", "identity", "generation", "byte_offset", "anchor",
              "skip_fragment", "version")


def _exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def no_sidecars(path):
    if any(_exists(path.with_name(path.name + suffix)) for suffix in ("-wal", "-shm", "-journal")):
        raise Fenced("Unresolved SQLite sidecar")


def safe_file(path, mode, group=None):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != mode
            or (group is not None and info.st_gid != group)):
        raise Fenced("Unsafe handoff file")
    return info


def source_seal(path, check=lambda: None):
    no_sidecars(path)
    original = safe_file(path, 0o600)
    if not 0 < original.st_size <= _SOURCE_CAP:
        raise Fenced("Source exceeds prototype bounds")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        identity = os.fstat(stream.fileno())
        if not os.path.samestat(original, identity):
            raise Fenced("Source changed during open")
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            check()
            digest.update(block)
    # atime is allowed to change when the source is read.
    updated = safe_file(path, 0o600)
    if (not os.path.samestat(identity, updated) or identity.st_size != updated.st_size
            or identity.st_mtime_ns != updated.st_mtime_ns
            or identity.st_ctime_ns != updated.st_ctime_ns):
        raise Fenced("Source changed during reconciliation")
    no_sidecars(path)
    check()
    return digest.hexdigest(), identity


def verify_projection(source, image, started):
    """Check all output rows independently of the incremental capture path."""
    schema = image.execute("SELECT type, name FROM sqlite_schema").fetchall()
    expected_tables = {"authority", *(table for table, _, _ in _LAYOUT.values())}
    if set(schema) != {("table", table) for table in expected_tables}:
        raise Fenced("Unexpected publication schema")
    if image.execute("SELECT created FROM authority").fetchall() != [(started,)]:
        raise Fenced("Incorrect capture timestamp")
    summaries = {
        "observations": (),
        "decisions": ("decision = 'withheld'", "outcome = 'simulated'"),
        "notifications": ("state = 'pending'", "state = 'uncertain'"),
    }
    for name, (query, project) in _FEEDS.items():
        table, _, width = _LAYOUT[name]
        key = "observation_id" if name == "decisions" else "id"
        columns = image.execute(f"PRAGMA table_info({table})").fetchall()
        if len(columns) != width:
            raise Fenced("Unexpected projection columns")
        expected = [tuple(project(row).values())
                    for row in source.execute(query, (MAX_ROW_ID, -1))]
        actual = image.execute(f"SELECT * FROM {table} ORDER BY {key} DESC").fetchall()
        # SQLite can coerce values according to column affinity. Check type as well as equality.
        if ([[type(value) for value in row] for row in actual]
                != [[type(value) for value in row] for row in expected] or actual != expected):
            raise Fenced("Inexact sanitized projection")
        filters = summaries[name]
        if filters:
            counts = ", ".join(f"count(CASE WHEN {condition} THEN 1 END)" for condition in filters)
            if (source.execute(f"SELECT {counts} FROM {table} WHERE {key} > 0").fetchone()
                    != image.execute(f"SELECT {counts} FROM {table}").fetchone()):
                raise Fenced("Inexact projection summary")


def handoff(writer, log_path, ticket, consume, quiescent, phase=lambda name: None):
    """Adopt one bounded range in the existing supervised monitor process."""
    binding(ticket)
    if current_writer.get() is not writer or writer._authority is not None or writer._eligible:
        raise Fenced("Handoff requires fenced monitor custody")

    def require_quiescent():
        if not quiescent():
            raise Fenced("Management endpoints must be stopped")

    require_quiescent()
    started = _tick()

    def capture_budget():
        if _tick() - started >= _CAPTURE_NS:
            raise Fenced("Capture budget exceeded")

    def freshness():
        if not 0 <= _tick() - started < _AGE_NS:
            raise Fenced("Original capture expired")

    seal, origin = source_seal(writer.source, capture_budget)
    if seal != ticket["seal"]:
        raise Fenced("Source differs from externally approved state")

    def verify_source(check):
        fresh_seal, current = source_seal(writer.source, check)
        if not os.path.samestat(origin, current) or fresh_seal != seal:
            raise Fenced("Source changed under custody")
        if not checkpoint_matches(log_path, checkpoint):
            raise Fenced("Log checkpoint lineage changed")
        check()

    stage = Path(mkdtemp(prefix=".handoff-", dir=writer.directory))
    staged_writer = PublicationWriter(writer.source.parent, stage, writer.group)
    staged_image = stage / _NAME
    output_path = writer.directory / _NAME
    authority_path = writer.directory / _AUTHORITY
    try:
        staged_writer._prepare_image(staged_image)
        with closing(sqlite3.connect(writer.source.as_uri() + "?mode=ro", uri=True, timeout=0)) as source:
            source.execute("PRAGMA query_only=ON")
            source.execute("PRAGMA trusted_schema=OFF")
            source.set_progress_handler(lambda: _tick() - started >= _CAPTURE_NS, 1000)
            source.execute("BEGIN")
            validate_current_schema(source)
            columns = source.execute("PRAGMA table_info(log_checkpoint)").fetchall()
            checkpoints = source.execute("SELECT * FROM log_checkpoint LIMIT 2").fetchall()
            if (tuple(row[1] for row in columns) != CHECKPOINT or len(checkpoints) != 1
                    or checkpoints[0][0] != 1
                    or source.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger'").fetchone()):
                raise Fenced("Unexpected source checkpoint or schema")
            checkpoint = Checkpoint(*checkpoints[0][1:])
            with closing(sqlite3.connect(staged_image, timeout=0)) as output:
                output.set_progress_handler(lambda: _tick() - started >= _CAPTURE_NS, 1000)
                output.execute("PRAGMA synchronous=EXTRA")
                output.execute(f"PRAGMA max_page_count={_MAX_PAGES}")
                with output:
                    output.execute("BEGIN IMMEDIATE")
                    high = writer._capture(source, output, _INITIAL_LIMIT, capture_budget)
                    output.execute("UPDATE authority SET created=?", (started,))
                verify_projection(source, output, started)
        no_sidecars(staged_image)
        no_sidecars(output_path)
        if not 0 < staged_image.stat().st_size <= _PAGE_SIZE * _MAX_PAGES:
            raise Fenced("Publication image exceeds cap")
        verify_source(capture_budget)
        require_quiescent()
        phase("reconciled")
        start, stop = consume(ticket | {"nonce": token_hex(32)})
        phase("consumed")
        with staged_image.open("rb") as stream:
            os.fsync(stream.fileno())
        phase("image_synced")
        os.fsync(staged_writer._authority)
        phase("authority_synced")
        for path in (authority_path, output_path):
            if _exists(path):
                safe_file(path, 0o640, writer.group)
                if path == authority_path:
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as stream:
                        try:
                            _read_generation(stream.fileno())
                        except StateUnavailable:
                            pass
                        else:
                            raise Fenced("Retired authority is still live")
                os.replace(path, stage / ("retired-" + path.name))
                phase("retired_" + path.name)
        os.replace(staged_image, output_path)
        phase("image_installed")
        os.replace(stage / _AUTHORITY, authority_path)
        phase("authority_installed")
        sync_directory(stage)
        phase("stage_synced")
        sync_directory(writer.directory)
        phase("publication_synced")
        verify_source(freshness)
        require_quiescent()
        phase("before_grant")
        writer.adopt_handoff(staged_writer, origin, high, started, start, stop)
        phase("granted")
    except BaseException:
        writer.stop_publication()
        raise
    finally:
        if staged_writer._authority is not None:
            os.close(staged_writer._authority)
