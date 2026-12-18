"""Create consistently configured SQLite connections."""

import sqlite3
from pathlib import Path


def read_write_uri(db_path: str | Path) -> str:
    """Return a SQLite read/write/create URI for a resolved database path."""
    path = Path(db_path).expanduser().resolve()
    return f"{path.as_uri()}?mode=rwc"


def create_read_write_connection(
    db_path: str | Path,
    *,
    init_sql: str | None = None,
) -> sqlite3.Connection:
    """Open a configured SQLite connection and optionally initialize its schema.

    Args:
        db_path: SQLite database path. A missing file is created.
        init_sql: Optional SQL script executed before returning the connection.

    Returns:
        A connection using `sqlite3.Row` and foreign-key enforcement.

    Raises:
        sqlite3.Error: If the connection or schema initialization fails.
    """
    connection = sqlite3.connect(read_write_uri(db_path), uri=True)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        if init_sql is not None:
            with connection:
                connection.executescript(init_sql)
    except BaseException:
        connection.close()
        raise
    return connection
