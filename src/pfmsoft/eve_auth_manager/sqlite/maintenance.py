"""Explicit SQLite maintenance operations."""

import sqlite3
from contextlib import closing
from pathlib import Path

from pfmsoft.eve_auth_manager.sqlite.manager import SqliteAuthManager


def reset_database(db_path: str | Path) -> None:
    """Delete and recreate the auth database, discarding all stored state.

    The operation does not revoke tokens remotely. Close other database
    connections before resetting. Reinitialization may contact EVE SSO and
    can fail after the previous database has already been deleted.

    Args:
        db_path: Path of the database to replace.
    """
    path = Path(db_path)
    path.unlink(missing_ok=True)
    with SqliteAuthManager(path) as manager:
        manager.get_all_credentials()


def check_database(db_path: str | Path) -> list[str]:
    """Run SQLite's integrity check using a read-only connection.

    Args:
        db_path: Path to an existing SQLite database.

    Returns:
        SQLite's integrity check messages; a healthy database returns ``["ok"]``.

    Raises:
        sqlite3.Error: If the database cannot be opened or checked.
    """
    uri = f"{Path(db_path).expanduser().resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        return [row[0] for row in connection.execute("PRAGMA integrity_check")]


def vacuum_database(db_path: str | Path) -> None:
    """Reclaim unused SQLite pages in an existing database.

    Args:
        db_path: Path to an existing SQLite database.

    Raises:
        sqlite3.Error: If the database cannot be opened or vacuumed.
    """
    uri = f"{Path(db_path).expanduser().resolve().as_uri()}?mode=rw"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.execute("VACUUM")
