"""Tests for local SQLite connection helpers."""

import sqlite3
from pathlib import Path

import pytest

from pfmsoft.eve_auth_manager.helpers.sqlite_connection import (
    create_read_write_connection,
    read_write_uri,
)


def test_create_connection_configures_schema_and_rows(tmp_path: Path) -> None:
    """New connections should enforce rows and foreign keys."""
    database = tmp_path / "database with spaces.sqlite"
    connection = create_read_write_connection(
        database,
        init_sql="""
        CREATE TABLE parent (id INTEGER PRIMARY KEY);
        CREATE TABLE child (
            parent_id INTEGER REFERENCES parent(id) ON DELETE CASCADE
        );
        """,
    )
    try:
        assert connection.row_factory is sqlite3.Row
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        connection.execute("INSERT INTO parent (id) VALUES (1)")
        connection.execute("INSERT INTO child (parent_id) VALUES (1)")
        connection.execute("DELETE FROM parent WHERE id = 1")
        assert connection.execute("SELECT * FROM child").fetchall() == []
    finally:
        connection.close()


def test_read_write_uri_resolves_path_and_handles_characters(tmp_path: Path) -> None:
    """SQLite URIs should safely encode filesystem path characters."""
    database = tmp_path / "auth data #1.sqlite"

    uri = read_write_uri(database)

    assert "%20" in uri
    assert "%23" in uri
    assert uri.endswith("?mode=rwc")


def test_create_connection_closes_after_schema_failure(tmp_path: Path) -> None:
    """Schema initialization failures should not retain an open connection."""
    database = tmp_path / "auth.sqlite"

    with pytest.raises(sqlite3.Error):
        create_read_write_connection(database, init_sql="INVALID SQL")

    connection = sqlite3.connect(database)
    try:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        connection.close()
