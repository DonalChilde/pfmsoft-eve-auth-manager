"""Explicit maintenance operations for an existing SQLite database."""

import sqlite3
from contextlib import closing
from pathlib import Path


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
