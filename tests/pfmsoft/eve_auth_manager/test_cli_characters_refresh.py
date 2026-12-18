"""Tests for the characters refresh CLI command."""

from pathlib import Path
from types import SimpleNamespace
from typing import Self
from unittest.mock import MagicMock
from uuid import UUID

import pytest
import typer
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.service as service_module
from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
    DecodeTokenError,
    TokenRefreshError,
)
from pfmsoft.eve_auth_manager.cli import main_typer
from pfmsoft.eve_auth_manager.cli.characters.refresh import refresh
from pfmsoft.eve_auth_manager.models import AuthorizedCharacter, OauthToken
from pfmsoft.eve_auth_manager.protocols import CharacterIdentityMismatchError
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings


def _make_context(tmp_path: Path) -> SimpleNamespace:
    """Build a minimal context object with configured settings."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    return SimpleNamespace(obj={SETTINGS_KEY: settings})


def _make_character(*, credential_id: UUID, character_id: int) -> AuthorizedCharacter:
    """Create a mocked authorized character value."""
    return AuthorizedCharacter(
        character_id=character_id,
        credential_id=credential_id,
        character_name=f"Character {character_id}",
        expires_at=4_600,
        oauth_token=OauthToken(
            token_data={
                "access_token": "access-token",
                "refresh_token": "refresh-token",
                "expires_in": 3_600,
                "token_type": "Bearer",
            }
        ),
    )


def test_refresh_requires_credential_selector(tmp_path: Path) -> None:
    """Refresh should require either a credential ID or credential name."""
    ctx = _make_context(tmp_path)

    with pytest.raises(typer.BadParameter, match="Either --credential-id"):
        refresh(ctx, quiet=True)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (TokenRefreshError("private-token-marker"), "Token refresh failed"),
        (DecodeTokenError("private-token-marker"), "Token validation failed"),
        (
            CharacterIdentityMismatchError("private-token-marker"),
            "Token validation failed",
        ),
    ],
)
@pytest.mark.parametrize("single", [False, True])
@pytest.mark.parametrize("quiet", [False, True])
def test_refresh_reports_token_errors_and_possible_partial_updates(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    error: Exception,
    message: str,
    single: bool,
    quiet: bool,
) -> None:
    """Token failures are visible without leaking exception details or results."""
    fake_manager = MagicMock()
    fake_manager.__enter__.return_value = fake_manager
    fake_manager.get_credential.return_value = SimpleNamespace(
        credential_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    )
    method = (
        fake_manager.refresh_character if single else fake_manager.refresh_characters
    )
    method.side_effect = error
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=fake_manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        "refresh",
        "--credential-name",
        "main",
    ]
    if single:
        args.extend(["--character-id", "42"])
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert message in result.stderr
    assert "private-token-marker" not in result.stderr
    assert ("Some characters may already have been refreshed" in result.stderr) is (
        not single
    )
    assert result.stdout == ""
    fake_manager.__exit__.assert_called_once()
    assert fake_manager.__exit__.call_args.args[1] is error


@pytest.mark.parametrize("single", [False, True])
def test_refresh_preserves_unexpected_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, single: bool
) -> None:
    """Unexpected failures are not converted into token errors."""
    fake_manager = MagicMock()
    fake_manager.__enter__.return_value = fake_manager
    fake_manager.get_credential.return_value = SimpleNamespace(
        credential_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    )
    error = RuntimeError("unexpected failure")
    method = (
        fake_manager.refresh_character if single else fake_manager.refresh_characters
    )
    method.side_effect = error
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=fake_manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        "refresh",
        "--credential-name",
        "main",
        "--quiet",
    ]
    if single:
        args.extend(["--character-id", "42"])

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exception is error
    assert result.stdout == ""
    fake_manager.__exit__.assert_called_once()


def test_refresh_single_character_delegates_to_refresh_character(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Refresh should call the single-character refresh path when an ID is given."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("44444444-4444-4444-4444-444444444444")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self,
            *,
            credential_id: UUID | None = None,
            credential_name: str | None = None,
        ) -> object:
            calls["get_credential"] = {
                "credential_id": credential_id,
                "credential_name": credential_name,
            }
            return SimpleNamespace(credential_id=credential_id)

        def refresh_character(
            self,
            credential_id: UUID,
            character_id: int,
            *,
            min_seconds: int,
        ) -> AuthorizedCharacter:
            calls["refresh_character"] = {
                "credential_id": credential_id,
                "character_id": character_id,
                "min_seconds": min_seconds,
            }
            return _make_character(
                credential_id=credential_id, character_id=character_id
            )

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    refresh(
        ctx,
        credential_id=credential_id,
        character_id=55,
        min_seconds=180,
        quiet=True,
    )  # type: ignore[arg-type]

    assert calls["get_credential"] == {
        "credential_id": credential_id,
        "credential_name": None,
    }
    assert calls["refresh_character"] == {
        "credential_id": credential_id,
        "character_id": 55,
        "min_seconds": 180,
    }


def test_refresh_all_characters_exits_cleanly_when_none_found(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Refresh should exit successfully when no characters exist for the credential."""
    ctx = _make_context(tmp_path)
    resolved_cred_id = UUID("55555555-5555-5555-5555-555555555555")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self,
            *,
            credential_id: UUID | None = None,
            credential_name: str | None = None,
        ) -> object:
            calls["get_credential"] = {
                "credential_id": credential_id,
                "credential_name": credential_name,
            }
            return SimpleNamespace(credential_id=credential_id or resolved_cred_id)

        def refresh_characters(
            self,
            credential_id: UUID,
            *,
            character_ids: object,
            min_seconds: int,
        ) -> list[AuthorizedCharacter]:
            calls["refresh_characters"] = {
                "credential_id": credential_id,
                "character_ids": character_ids,
                "min_seconds": min_seconds,
            }
            return []

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    with pytest.raises(typer.Exit) as exc_info:
        refresh(ctx, credential_name="main", quiet=True)  # type: ignore[arg-type]

    assert exc_info.value.exit_code == 0
    assert calls["get_credential"] == {"credential_id": None, "credential_name": "main"}
    assert calls["refresh_characters"] == {
        "credential_id": resolved_cred_id,
        "character_ids": None,
        "min_seconds": 300,
    }


def test_refresh_all_characters_prints_updated_entries(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Refresh should print a heading and refreshed characters when updates exist."""
    ctx = _make_context(tmp_path)
    resolved_cred_id = UUID("66666666-6666-6666-6666-666666666666")

    class FakeManager:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self,
            *,
            credential_id: UUID | None = None,
            credential_name: str | None = None,
        ) -> object:
            return SimpleNamespace(credential_id=credential_id or resolved_cred_id)

        def refresh_characters(
            self,
            credential_id: UUID,
            *,
            character_ids: object,
            min_seconds: int,
        ) -> list[AuthorizedCharacter]:
            assert credential_id == resolved_cred_id
            assert character_ids is None
            assert min_seconds == 450
            return [
                _make_character(credential_id=resolved_cred_id, character_id=7),
                _make_character(credential_id=resolved_cred_id, character_id=9),
            ]

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    refresh(ctx, credential_name="main", min_seconds=450, quiet=False)  # type: ignore[arg-type]

    assert capsys.readouterr().out == (
        "# Processed characters:\n\n- 7: Character 7\n- 9: Character 9\n"
    )
