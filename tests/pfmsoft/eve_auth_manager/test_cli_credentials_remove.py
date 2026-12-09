"""Tests for the credentials remove CLI command."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.credentials.remove as remove_module
import pfmsoft.eve_auth_manager.cli.main_typer as main_typer
import pfmsoft.eve_auth_manager.service as service_module
from pfmsoft.eve_auth_manager.auth.oauth_tokens import TokenRevocationError
from pfmsoft.eve_auth_manager.cli.credentials.remove import remove_credential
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
def test_remove_reports_revocation_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, quiet: bool
) -> None:
    """Revocation failure remains visible without exposing token details."""
    manager = MagicMock()
    manager.__enter__.return_value = manager
    error = TokenRevocationError("private-token-marker")
    manager.remove_credential.side_effect = error
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = [
        "--application-directory",
        str(tmp_path),
        "credentials",
        "remove",
        str(UUID(int=1)),
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Token revocation failed." in result.stderr
    assert "may have been revoked remotely" in result.stderr
    assert (
        "Some characters may already have been revoked and removed locally"
        in result.stderr
    )
    assert "Credential was not removed" in result.stderr
    assert "private-token-marker" not in result.stderr
    manager.__exit__.assert_called_once()
    assert manager.__exit__.call_args.args[1] is error


def test_remove_preserves_unexpected_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Unexpected exceptions remain unconverted."""
    manager = MagicMock()
    manager.__enter__.return_value = manager
    error = RuntimeError("unexpected failure")
    manager.remove_credential.side_effect = error
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "credentials",
            "remove",
            str(UUID(int=1)),
            "--quiet",
        ],
    )

    assert result.exception is error
    assert result.stdout == ""
    manager.__exit__.assert_called_once()


def test_remove_credential_delegates_to_auth_manager(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Remove credential should call the auth manager with the requested UUID."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("33333333-3333-3333-3333-333333333333")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def remove_credential(self, requested_cred_id: UUID) -> dict[UUID, str]:
            calls["credential_id"] = requested_cred_id
            return {requested_cred_id: "Main App"}

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    remove_credential(ctx, credential_id, quiet=True)  # type: ignore[arg-type]

    assert calls["credential_id"] == credential_id


def test_remove_credential_prints_confirmation_when_not_quiet(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Remove credential should print the removal confirmation in normal mode."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("44444444-4444-4444-4444-444444444444")
    printed: list[str] = []
    console_kwargs: list[dict[str, object]] = []

    class FakeConsole:
        def __init__(self, **kwargs: object) -> None:
            console_kwargs.append(dict(kwargs))

        def print(self, message: str) -> None:
            printed.append(message)

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def remove_credential(self, requested_cred_id: UUID) -> dict[UUID, str]:
            assert requested_cred_id == credential_id
            return {requested_cred_id: "Main App"}

    monkeypatch.setattr(remove_module, "Console", FakeConsole)
    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    remove_credential(ctx, credential_id, quiet=False)  # type: ignore[arg-type]

    assert console_kwargs == [{"stderr": True}]
    assert printed == [
        f"Credential with ID {credential_id} - Main App has been removed.",
    ]
