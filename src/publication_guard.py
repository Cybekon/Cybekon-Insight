"""Restrict an opted-in Lane B database to the supervised monitor writer."""

import os
import sqlite3
import stat
import sys
from contextvars import ContextVar
from pathlib import Path
from urllib.parse import unquote, urlsplit


MARKER = ".lane-b-writer"
writer = ContextVar("lane_b_writer", default=None)


def before_write(uri: str, *, affects_publication: bool, publication_kind: str | None = None):
    if sys.platform != "linux":
        return
    path = Path(unquote(urlsplit(uri).path))
    session = writer.get()
    try:
        marker = path.with_name(MARKER).lstat()
    except FileNotFoundError:
        if session is not None and session.source == path:
            session.stop_publication()
            raise sqlite3.OperationalError("Lane B writer marker disappeared.") from None
        return
    except OSError:
        if session is not None and session.source == path:
            session.stop_publication()
        raise

    if (session is None or session.source != path
            or not stat.S_ISREG(marker.st_mode) or marker.st_uid != os.geteuid()
            or marker.st_nlink != 1 or stat.S_IMODE(marker.st_mode) != 0o600):
        if session is not None and session.source == path:
            session.stop_publication()
        raise sqlite3.OperationalError("Lane B state requires its supervised monitor writer.")
    session.before_write(affects_publication, publication_kind)
    return session


def track_publication_keys(
    connection: sqlite3.Connection, feed: str, select_keys: str, parameters: tuple,
) -> None:
    """Capture affected keys in the transaction before changing projected rows."""
    session = writer.get()
    if session is None or not session.tracking_changes:
        return
    try:
        session.track_keys(feed, connection.execute(select_keys, parameters))
    except sqlite3.Error:
        session.stop_publication()


def uncertain_write() -> None:
    session = writer.get()
    if session is not None:
        session.stop_publication()
