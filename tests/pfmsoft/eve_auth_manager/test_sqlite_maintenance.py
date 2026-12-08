"""Tests for explicit SQLite maintenance operations."""

import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import pfmsoft.eve_auth_manager.sqlite.maintenance as maintenance_module
import pfmsoft.eve_auth_manager.sqlite.manager as manager_module
from pfmsoft.eve_auth_manager.sqlite.maintenance import check_database, vacuum_database
from pfmsoft.eve_auth_manager.sqlite.manager import SqliteAuthManager
from pfmsoft.eve_auth_manager.sqlite.query_helpers import load_table_definitions


@pytest.fixture
def database(tmp_path: Path) -> Path:
    """Create an application database with a populated credential."""
    path = tmp_path / "auth #1%.sqlite"
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.executescript(load_table_definitions())
        connection.execute(
            """INSERT INTO credentials
               (credential_id, name, description, client_id, client_secret, callback_url,
                scopes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            ("id", "name", "description", "client", "secret", "url", "[]", 1),
        )
    return path


def test_check_database_uses_existing_database_without_changes(database: Path) -> None:
    """An integrity check reports SQLite results without modifying the database."""
    before = database.read_bytes()

    assert check_database(database) == ["ok"]

    assert database.read_bytes() == before


def test_vacuum_reclaims_free_pages_and_preserves_rows(database: Path) -> None:
    """Vacuum reclaims free pages without changing the existing credential."""
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("CREATE TABLE disposable (data TEXT)")
        connection.executemany(
            "INSERT INTO disposable VALUES (?)", [("x" * 4000,)] * 100
        )
        connection.execute("DROP TABLE disposable")
        free_pages = connection.execute("PRAGMA freelist_count").fetchone()[0]
    original_size = database.stat().st_size
    assert free_pages > 0

    vacuum_database(database)

    assert database.stat().st_size < original_size
    assert check_database(database) == ["ok"]
    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute(
            "SELECT credential_id, name FROM credentials"
        ).fetchall() == [("id", "name")]


@pytest.mark.parametrize("operation", [check_database, vacuum_database])
def test_maintenance_does_not_create_missing_database(
    tmp_path: Path, operation: Callable[[Path], list[str] | None]
) -> None:
    """Maintenance fails for a missing database instead of creating one."""
    path = tmp_path / "missing.sqlite"
    with pytest.raises(sqlite3.OperationalError):
        operation(path)
    assert not path.exists()


@pytest.mark.parametrize("existing", [True, False])
def test_reset_database_recreates_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing: bool
) -> None:
    """Reset creates an empty database, replacing existing application state."""
    path = tmp_path / "auth.sqlite"
    if existing:
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.executescript(load_table_definitions())
            connection.execute(
                """INSERT INTO credentials
                   (credential_id, name, description, client_id, client_secret, callback_url,
                    scopes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                ("id", "name", "description", "client", "secret", "url", "[]", 1),
            )
            connection.execute(
                """INSERT INTO authorized_characters
                   (credential_id, character_id, character_name, expires_at, oauth_token)
                   VALUES (?, ?, ?, ?, ?)""",
                ("id", 42, "character", 1, "{}"),
            )
            connection.execute(
                "INSERT INTO oauth_metadata (created_at, oauth_metadata) VALUES (?, ?)",
                (1, "{}"),
            )
    monkeypatch.setattr(manager_module, "config_http_client", MagicMock())
    monkeypatch.setattr(SqliteAuthManager, "_ensure_oauth_metadata", MagicMock())
    revoke_token = MagicMock()
    monkeypatch.setattr(
        manager_module.token_tools, "revoke_refresh_token", revoke_token
    )

    maintenance_module.reset_database(path)

    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("SELECT * FROM credentials").fetchall() == []
        assert (
            connection.execute("SELECT * FROM authorized_characters").fetchall() == []
        )
        assert connection.execute("SELECT * FROM oauth_metadata").fetchall() == []
    revoke_token.assert_not_called()


def test_reset_database_propagates_initialization_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reset reports initialization failure rather than pretending it succeeded."""
    manager = MagicMock()
    manager.__enter__.side_effect = RuntimeError("initialization failed")
    monkeypatch.setattr(
        maintenance_module, "SqliteAuthManager", MagicMock(return_value=manager)
    )

    with pytest.raises(RuntimeError, match="initialization failed"):
        maintenance_module.reset_database(tmp_path / "auth.sqlite")
