"""Tests for the credentials add CLI command."""

import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.credentials.add as add_module
import pfmsoft.eve_auth_manager.cli.helpers as cli_helpers
import pfmsoft.eve_auth_manager.cli.main_typer as main_typer
import pfmsoft.eve_auth_manager.service as service_module
from pfmsoft.eve_auth_manager.cli.credentials.add import add_credentials
from pfmsoft.eve_auth_manager.models import EsiAppCredential
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings


def _make_context(tmp_path: Path) -> SimpleNamespace:
    """Build a minimal context object with configured settings."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    return SimpleNamespace(obj={SETTINGS_KEY: settings})


@pytest.mark.parametrize("quiet", [False, True])
def test_add_credentials_reports_sqlite_failure(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    quiet: bool,
) -> None:
    """SQLite failures are visible and do not expose exception details."""
    manager = MagicMock()
    manager.__enter__.return_value = manager
    error = sqlite3.OperationalError("private-database-marker")
    manager.add_credential.side_effect = error
    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: manager)
    monkeypatch.setattr(main_typer, "setup_logging", lambda log_dir: None)
    monkeypatch.setattr(
        cli_helpers,
        "get_stdin",
        lambda: json.dumps(
            {
                "name": "Main App",
                "description": "",
                "clientId": "client-id",
                "clientSecret": "secret",
                "callbackUrl": "http://localhost/callback",
                "scopes": [],
            }
        ),
    )
    args = [
        "--application-directory",
        str(tmp_path),
        "credentials",
        "add",
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Credential could not be added." in result.stderr
    assert "private-database-marker" not in result.stderr
    assert "Credentials added successfully" not in result.stderr
    manager.__exit__.assert_called_once()


def test_add_credentials_preserves_unexpected_failures(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Unexpected storage failures are not converted into SQLite errors."""
    manager = MagicMock()
    manager.__enter__.return_value = manager
    error = RuntimeError("unexpected failure")
    manager.add_credential.side_effect = error
    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: manager)
    monkeypatch.setattr(main_typer, "setup_logging", lambda log_dir: None)
    monkeypatch.setattr(
        cli_helpers,
        "get_stdin",
        lambda: json.dumps(
            {
                "name": "Main App",
                "description": "",
                "clientId": "client-id",
                "clientSecret": "secret",
                "callbackUrl": "http://localhost/callback",
                "scopes": [],
            }
        ),
    )

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "credentials",
            "add",
            "--quiet",
        ],
    )

    assert result.exception is error
    assert result.stdout == ""
    assert "Credential could not be added." not in result.stderr
    manager.__exit__.assert_called_once()


def test_add_credentials_reads_json_from_stdin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Add credentials should validate stdin JSON and store the credential."""
    ctx = _make_context(tmp_path)
    added_id = UUID("11111111-1111-1111-1111-111111111111")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def add_credential(self, credentials: EsiAppCredential) -> dict[UUID, str]:
            calls["credentials"] = credentials
            return {added_id: credentials.name}

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(
        cli_helpers,
        "get_stdin",
        lambda: json.dumps(
            {
                "name": "Main App",
                "description": "Primary credential",
                "clientId": "client-id",
                "clientSecret": "secret",
                "callbackUrl": "http://localhost/callback",
                "scopes": ["esi-characters.read_contacts.v1"],
            }
        ),
    )

    add_credentials(ctx, quiet=True)  # type: ignore[arg-type]

    assert calls["credentials"] == EsiAppCredential(
        name="Main App",
        description="Primary credential",
        clientId="client-id",
        clientSecret="secret",
        callbackUrl="http://localhost/callback",
        scopes=["esi-characters.read_contacts.v1"],
    )


def test_add_credentials_reads_json_from_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Add credentials should read and validate JSON from a file path."""
    ctx = _make_context(tmp_path)
    creds_path = tmp_path / "credentials.json"
    creds_path.write_text(
        json.dumps(
            {
                "name": "Backup App",
                "description": "Secondary credential",
                "clientId": "backup-id",
                "clientSecret": "backup-secret",
                "callbackUrl": "http://localhost/backup",
                "scopes": [],
            }
        ),
        encoding="utf-8",
    )
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def add_credential(self, credentials: EsiAppCredential) -> dict[UUID, str]:
            calls["credentials"] = credentials
            return {UUID("22222222-2222-2222-2222-222222222222"): credentials.name}

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    add_credentials(ctx, credentials_file=creds_path, quiet=True)  # type: ignore[arg-type]

    assert calls["credentials"] == EsiAppCredential(
        name="Backup App",
        description="Secondary credential",
        clientId="backup-id",
        clientSecret="backup-secret",
        callbackUrl="http://localhost/backup",
        scopes=[],
    )


def test_add_credentials_reports_file_load_and_success_when_not_quiet(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Add credentials should report file loading and successful storage."""
    ctx = _make_context(tmp_path)
    creds_path = tmp_path / "credentials.json"
    creds_path.write_text(
        json.dumps(
            {
                "name": "Backup App",
                "description": "Secondary credential",
                "clientId": "backup-id",
                "clientSecret": "backup-secret",
                "callbackUrl": "http://localhost/backup",
                "scopes": [],
            }
        ),
        encoding="utf-8",
    )
    added_id = UUID("33333333-3333-3333-3333-333333333333")
    printed: list[object] = []
    console_kwargs: list[dict[str, object]] = []

    class FakeConsole:
        def __init__(self, **kwargs: object) -> None:
            console_kwargs.append(dict(kwargs))

        def print(self, message: object) -> None:
            printed.append(message)

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def add_credential(self, credentials: EsiAppCredential) -> dict[UUID, str]:
            return {added_id: credentials.name}

    monkeypatch.setattr(add_module, "Console", FakeConsole)
    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    add_credentials(ctx, credentials_file=creds_path, quiet=False)  # type: ignore[arg-type]

    assert console_kwargs == [{"stderr": True}]
    assert printed == [
        f"Loading credentials from {creds_path}...",
        f"Credentials added successfully for Backup App with ID: {added_id}",
    ]
