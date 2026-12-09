"""Tests for the characters example CLI command."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import pytest
import typer
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.characters.example as example_module
import pfmsoft.eve_auth_manager.cli.main_typer as main_typer
from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
    DecodeTokenError,
    TokenRefreshError,
)
from pfmsoft.eve_auth_manager.protocols import (
    CharacterNotFoundError,
    CredentialNotFoundError,
)
from pfmsoft.eve_auth_manager.service import CharacterAttributesRequestError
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
def test_example_prints_character_attributes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, quiet: bool
) -> None:
    """Example should print the service response as JSON on stdout."""
    manager = MagicMock()
    manager.__enter__.return_value = manager
    manager.get_character_attributes.return_value = {
        "intelligence": 20,
        "memory": 21,
    }
    monkeypatch.setattr(example_module, "EveAuthManager", lambda path: manager)
    monkeypatch.setattr(main_typer, "setup_logging", lambda log_dir: None)
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        "example",
        "--credential-name",
        "main",
        "--character-id",
        "42",
        "--indent",
        "2",
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 0
    assert json.loads(result.stdout) == {"intelligence": 20, "memory": 21}
    assert result.stderr == ""
    manager.get_character_attributes.assert_called_once_with(
        credential_id=None,
        credential_name="main",
        character_id=42,
        min_seconds=300,
    )


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (CredentialNotFoundError(credential_name="main"), "Credential"),
        (
            CharacterNotFoundError(
                credential_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
                character_id=42,
            ),
            "Character",
        ),
        (TokenRefreshError("private"), "Token refresh failed."),
        (DecodeTokenError("private"), "Token validation failed."),
        (
            CharacterAttributesRequestError("private"),
            "ESI character attributes request failed.",
        ),
    ],
)
@pytest.mark.parametrize("quiet", [False, True])
def test_example_reports_expected_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    error: Exception,
    message: str,
    quiet: bool,
) -> None:
    """Expected failures are visible on stderr without secrets or partial output."""
    manager = MagicMock()
    manager.__enter__.return_value = manager
    manager.get_character_attributes.side_effect = error
    monkeypatch.setattr(example_module, "EveAuthManager", lambda path: manager)
    monkeypatch.setattr(main_typer, "setup_logging", lambda log_dir: None)
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        "example",
        "--credential-name",
        "main",
        "--character-id",
        "42",
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert result.stdout == ""
    assert message in result.stderr
    assert "private" not in result.stderr


def test_example_requires_selectors(tmp_path: Path) -> None:
    """Example requires credential and character selectors."""
    from pfmsoft.eve_auth_manager.cli.characters.example import example

    ctx = _make_context(tmp_path)
    with pytest.raises(typer.BadParameter, match="Either --credential-id"):
        example(ctx, character_id=42)  # type: ignore[arg-type]
