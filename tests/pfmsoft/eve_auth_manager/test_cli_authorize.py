"""Tests for the authorize CLI command."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Self
from unittest.mock import MagicMock
from uuid import UUID

import pytest
import typer
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.authorize as authorize_module
import pfmsoft.eve_auth_manager.cli.helpers as cli_helpers
import pfmsoft.eve_auth_manager.service as service_module
from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
    DecodeTokenError,
    TokenRefreshError,
)
from pfmsoft.eve_auth_manager.cli import main_typer
from pfmsoft.eve_auth_manager.cli.authorize import authorize
from pfmsoft.eve_auth_manager.models import AuthorizedCharacter, OauthToken
from pfmsoft.eve_auth_manager.protocols import (
    CharacterIdentityMismatchError,
    CharacterNotFoundError,
    CredentialNotFoundError,
)
from pfmsoft.eve_auth_manager.service import EveAuthManager
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings


def _make_context(tmp_path: Path) -> SimpleNamespace:
    """Build a minimal Typer context replacement with configured settings."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    return SimpleNamespace(obj={SETTINGS_KEY: settings})


def _make_character(*, credential_id: UUID, character_id: int) -> AuthorizedCharacter:
    """Create an authorized character fixture for mocked auth manager calls."""
    return AuthorizedCharacter(
        character_id=character_id,
        credential_id=credential_id,
        character_name="Jane Capsuleer",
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


def test_authorize_requires_credential_selector(tmp_path: Path) -> None:
    """Authorize should require either a credential ID or credential name."""
    ctx = _make_context(tmp_path)

    with pytest.raises(
        typer.BadParameter, match="Either --credential-id or --credential-name"
    ):
        authorize(ctx, character_id=42, quiet=True)  # type: ignore[arg-type]


def test_authorize_delegates_payload_creation_to_service(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The CLI forwards parsed arguments and emits the service's payload."""
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    expected = {
        "credential_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "character_id": 42,
        "character_name": "Jane Capsuleer",
        "access_token": "access-token",
        "expires_at": 4600,
    }
    fake_service.get_authorization_payload.return_value = expected
    monkeypatch.setattr(authorize_module, "EveAuthManager", lambda path: fake_service)

    authorize(
        _make_context(tmp_path), credential_name="main", character_id=42, quiet=True
    )  # type: ignore[arg-type]

    fake_service.get_authorization_payload.assert_called_once_with(
        credential_id=None, credential_name="main", character_id=42, min_seconds=300
    )
    assert json.loads(capsys.readouterr().out) == expected


def test_authorize_does_not_refresh_when_output_exists(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An existing output file is rejected before the service starts."""
    path = tmp_path / "authorized.json"
    path.write_text("unchanged", encoding="utf-8")
    manager = MagicMock()
    monkeypatch.setattr(authorize_module, "EveAuthManager", manager)

    with pytest.raises(typer.BadParameter, match="already exists"):
        authorize(
            _make_context(tmp_path),
            credential_name="main",
            character_id=42,
            file_out=path,
        )  # type: ignore[arg-type]
    manager.assert_not_called()
    assert path.read_text(encoding="utf-8") == "unchanged"


@pytest.mark.parametrize(
    "error",
    [
        CredentialNotFoundError(credential_name="missing-app"),
        CharacterNotFoundError(
            credential_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
            character_id=42,
        ),
    ],
)
@pytest.mark.parametrize("quiet", [False, True])
@pytest.mark.parametrize("to_file", [False, True])
def test_authorize_reports_missing_entities_without_writing_output(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    error: Exception,
    quiet: bool,
    to_file: bool,
) -> None:
    """Expected lookup failures remain visible and never produce a payload."""
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    fake_service.get_authorization_payload.side_effect = error
    monkeypatch.setattr(
        authorize_module, "EveAuthManager", MagicMock(return_value=fake_service)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    output = tmp_path / "authorized.json"
    output.write_text("unchanged", encoding="utf-8")
    args = [
        "--application-directory",
        str(tmp_path),
        "authorize",
        "--credential-name",
        "missing-app",
        "--character-id",
        "42",
    ]
    if to_file:
        args.extend(["--to", str(output), "--overwrite"])
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args, terminal_width=200)

    assert result.exit_code == 1, result.output
    assert str(error) in result.stderr
    assert result.stdout == ""
    assert output.read_text(encoding="utf-8") == "unchanged"
    fake_service.__exit__.assert_called_once()


def test_authorize_does_not_convert_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Unexpected failures remain distinguishable from expected lookup errors."""
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    error = RuntimeError("unexpected failure")
    fake_service.get_authorization_payload.side_effect = error
    monkeypatch.setattr(
        authorize_module, "EveAuthManager", MagicMock(return_value=fake_service)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "authorize",
            "--credential-name",
            "main",
            "--character-id",
            "42",
            "--quiet",
        ],
    )

    assert result.exception is error
    assert result.exit_code != 0
    assert result.stdout == ""
    fake_service.__exit__.assert_called_once()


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
@pytest.mark.parametrize("quiet", [False, True])
@pytest.mark.parametrize("to_file", [False, True])
def test_authorize_reports_token_failures_without_output_or_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    error: Exception,
    message: str,
    quiet: bool,
    to_file: bool,
) -> None:
    """Token failures are visible without exposing exception data or output."""
    fake_manager = MagicMock()
    fake_manager.__enter__.return_value = fake_manager
    fake_manager.get_credential.return_value = SimpleNamespace(
        credential_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    )
    fake_manager.refresh_character.side_effect = error
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=fake_manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    output = tmp_path / "authorized.json"
    output.write_text("unchanged", encoding="utf-8")
    args = [
        "--application-directory",
        str(tmp_path),
        "authorize",
        "--credential-name",
        "main",
        "--character-id",
        "42",
    ]
    if to_file:
        args.extend(["--to", str(output), "--overwrite"])
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert message in result.stderr
    assert "private-token-marker" not in result.stderr
    assert result.stdout == ""
    assert output.read_text(encoding="utf-8") == "unchanged"
    fake_manager.__exit__.assert_called_once()
    assert fake_manager.__exit__.call_args.args[1] is error


@pytest.mark.parametrize(
    ("cli_options", "expected_name", "expected_character", "expected_seconds"),
    [
        ({}, "json-credential", 42, 120),
        (
            {"credential_name": "cli-credential", "character_id": 84, "min_seconds": 0},
            "cli-credential",
            84,
            0,
        ),
    ],
)
def test_authorize_combines_json_with_explicit_cli_options(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    cli_options: dict[str, object],
    expected_name: str,
    expected_character: int,
    expected_seconds: int,
) -> None:
    """Unspecified options preserve JSON values; explicit options override them."""
    credential_id = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            pass

        def get_credential(
            self, *, credential_id: UUID | None, credential_name: str | None
        ) -> object:
            calls["name"] = credential_name
            return SimpleNamespace(
                credential_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
            )

        def refresh_character(
            self, *, credential_id: UUID, character_id: int, min_seconds: int
        ) -> AuthorizedCharacter:
            calls["character"] = character_id
            calls["seconds"] = min_seconds
            return _make_character(
                credential_id=credential_id, character_id=character_id
            )

    path = tmp_path / "input.json"
    path.write_text(
        json.dumps(
            {
                "credential_name": "json-credential",
                "character_id": 42,
                "min_seconds": 120,
            }
        )
    )
    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    authorize(_make_context(tmp_path), json_args=path, **cli_options)  # type: ignore[arg-type]

    assert calls == {
        "name": expected_name,
        "character": expected_character,
        "seconds": expected_seconds,
    }
    assert json.loads(capsys.readouterr().out)["credential_id"] == str(credential_id)


def test_authorize_cli_uses_json_fields_and_default_lifetime(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The CLI accepts JSON fields without overriding them with option defaults."""
    credential_id = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            pass

        def get_credential(
            self, *, credential_id: UUID | None, credential_name: str | None
        ) -> object:
            calls["name"] = credential_name
            return SimpleNamespace(
                credential_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
            )

        def refresh_character(
            self, *, credential_id: UUID, character_id: int, min_seconds: int
        ) -> AuthorizedCharacter:
            calls["seconds"] = min_seconds
            return _make_character(
                credential_id=credential_id, character_id=character_id
            )

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(main_typer, "setup_logging", lambda *, log_dir: None)
    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "authorize", "--from", "-"],
        input='{"credential_name":"json-credential","character_id":42}',
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["credential_id"] == str(credential_id)
    assert calls == {"name": "json-credential", "seconds": 300}


def test_authorize_json_credential_id_is_overridden_by_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Canonical JSON selectors respect explicit CLI ID precedence."""
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    fake_service.get_authorization_payload.return_value = {
        "credential_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "character_id": 42,
        "character_name": "Jane",
        "access_token": "access-token",
        "expires_at": 1000,
    }
    monkeypatch.setattr(
        authorize_module, "EveAuthManager", MagicMock(return_value=fake_service)
    )
    path = tmp_path / "input.json"
    path.write_text(
        '{"credential_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",'
        '"credential_name":"main","character_id":42}',
        encoding="utf-8",
    )
    cli_id = UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
    authorize(_make_context(tmp_path), json_args=path, credential_id=cli_id, quiet=True)  # type: ignore[arg-type]
    fake_service.get_authorization_payload.assert_called_once_with(
        credential_id=cli_id, credential_name="main", character_id=42, min_seconds=300
    )


def test_authorize_cli_accepts_canonical_selectors_with_json(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Canonical CLI selectors override the corresponding JSON input fields."""
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    fake_service.get_authorization_payload.return_value = {
        "credential_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "character_id": 42,
        "character_name": "Jane",
        "access_token": "access-token",
        "expires_at": 1000,
    }
    monkeypatch.setattr(
        authorize_module, "EveAuthManager", MagicMock(return_value=fake_service)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    cli_id = UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "authorize",
            "--from",
            "-",
            "--credential-id",
            str(cli_id),
            "--credential-name",
            "cli-name",
            "--min-seconds",
            "-1",
        ],
        input='{"credential_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",'
        '"credential_name":"json-name","character_id":42}',
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["credential_id"] == str(cli_id)
    fake_service.get_authorization_payload.assert_called_once_with(
        credential_id=cli_id,
        credential_name="cli-name",
        character_id=42,
        min_seconds=-1,
    )


@pytest.mark.parametrize("min_seconds", ["-2", "1201"])
def test_authorize_cli_rejects_out_of_range_min_seconds(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, min_seconds: str
) -> None:
    """CLI threshold options enforce the shared supported range."""
    fake_service = MagicMock()
    monkeypatch.setattr(authorize_module, "EveAuthManager", fake_service)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "authorize",
            "--credential-name",
            "main",
            "--character-id",
            "42",
            "--min-seconds",
            min_seconds,
        ],
    )

    assert result.exit_code == 2
    fake_service.assert_not_called()


@pytest.mark.parametrize(
    ("field", "invalid_value", "option", "option_value", "expected"),
    [
        (
            "credential_id",
            "invalid-id",
            "--credential-id",
            "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
        ),
        ("credential_name", None, "--credential-name", "cli-name", "cli-name"),
        ("character_id", "invalid-number", "--character-id", "42", 42),
        ("min_seconds", None, "--min-seconds", "0", 0),
    ],
)
def test_authorize_cli_overrides_invalid_corresponding_json_field(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    field: str,
    invalid_value: object,
    option: str,
    option_value: str,
    expected: object,
) -> None:
    """Explicit options replace their JSON field before validating inputs."""
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    fake_service.get_authorization_payload.return_value = {
        "credential_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "character_id": 42,
        "character_name": "Jane",
        "access_token": "access-token",
        "expires_at": 1000,
    }
    monkeypatch.setattr(
        authorize_module, "EveAuthManager", MagicMock(return_value=fake_service)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    payload: dict[str, object] = {
        "credential_name": "json-name",
        "character_id": 41,
        "min_seconds": 120,
        "ignored": {"unused": True},
        field: invalid_value,
    }

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "authorize",
            "--from",
            "-",
            option,
            option_value,
            "--quiet",
        ],
        input=json.dumps(payload),
    )

    assert result.exit_code == 0, result.output
    assert result.stderr == ""
    assert json.loads(result.stdout)["character_name"] == "Jane"
    expected_arguments: dict[str, object] = {
        "credential_id": None,
        "credential_name": "json-name",
        "character_id": 41,
        "min_seconds": 120,
    }
    expected_arguments[field] = expected
    fake_service.get_authorization_payload.assert_called_once_with(**expected_arguments)


@pytest.mark.parametrize(
    ("payload", "options", "field"),
    [
        (
            {"credential_id": None, "character_id": 42},
            ["--credential-name", "main"],
            "credential_id",
        ),
        (
            {"credential_id": "bad-id", "character_id": 42},
            ["--credential-name", "main"],
            "credential_id",
        ),
        (
            {"credential_name": None, "character_id": 42},
            ["--credential-id", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
            "credential_name",
        ),
        (
            {"credential_name": "main", "character_id": 42, "min_seconds": None},
            [],
            "min_seconds",
        ),
        (
            {"credential_name": "main", "character_id": 42, "min_seconds": True},
            [],
            "min_seconds",
        ),
        (
            {"credential_name": "main", "character_id": 42, "min_seconds": "300"},
            [],
            "min_seconds",
        ),
    ],
)
def test_authorize_rejects_non_overridden_invalid_json_fields(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    payload: dict[str, object],
    options: list[str],
    field: str,
) -> None:
    """Unreplaced invalid fields remain errors, even with another selector."""
    service = MagicMock()
    monkeypatch.setattr(authorize_module, "EveAuthManager", service)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "authorize",
            "--from",
            "-",
            *options,
            "--quiet",
        ],
        input=json.dumps(payload),
    )

    assert result.exit_code == 2, result.output
    assert field in result.stderr
    assert result.stdout == ""
    service.assert_not_called()


@pytest.mark.parametrize(
    "payload",
    [
        '{"credential_name":',
        '{"cred_name":"legacy","character_id":42}',
    ],
)
def test_authorize_overrides_do_not_bypass_invalid_json_or_legacy_keys(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, payload: str
) -> None:
    """Overrides cannot bypass malformed JSON or prohibited legacy selectors."""
    service = MagicMock()
    monkeypatch.setattr(authorize_module, "EveAuthManager", service)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "authorize",
            "--from",
            "-",
            "--credential-name",
            "main",
            "--character-id",
            "42",
            "--quiet",
        ],
        input=payload,
    )
    assert result.exit_code == 2, result.output
    assert "--from" in result.stderr
    assert result.stdout == ""
    service.assert_not_called()


@pytest.mark.parametrize(
    "json_input",
    [
        '{"cred_name":"main","character_id":42}',
        (
            '{"cred_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",'
            '"credential_name":"main","character_id":42}'
        ),
    ],
)
def test_authorize_rejects_legacy_json_selectors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, json_input: str
) -> None:
    """Legacy selectors must not be silently ignored in favor of a different credential."""
    path = tmp_path / "input.json"
    path.write_text(json_input, encoding="utf-8")
    manager = MagicMock()
    monkeypatch.setattr(authorize_module, "EveAuthManager", manager)
    with pytest.raises(typer.BadParameter, match="credential_id.*credential_name"):
        authorize(_make_context(tmp_path), json_args=path, quiet=True)  # type: ignore[arg-type]
    manager.assert_not_called()


def test_authorize_prints_authorized_json_to_stdout(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Authorize should emit the authorized payload to stdout by default."""
    ctx = _make_context(tmp_path)
    resolved_cred_id = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None, credential_name: str | None
        ) -> object:
            calls["get_credential"] = {
                "credential_id": credential_id,
                "credential_name": credential_name,
            }
            return SimpleNamespace(credential_id=resolved_cred_id)

        def refresh_character(
            self,
            *,
            credential_id: UUID,
            character_id: int,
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

    authorize(
        ctx,
        credential_name="main-credential",
        character_id=42,
        min_seconds=120,
        quiet=True,
    )  # type: ignore[arg-type]

    payload = json.loads(capsys.readouterr().out)

    assert calls["get_credential"] == {
        "credential_id": None,
        "credential_name": "main-credential",
    }
    assert calls["refresh_character"] == {
        "credential_id": resolved_cred_id,
        "character_id": 42,
        "min_seconds": 120,
    }
    assert payload == {
        "credential_id": str(resolved_cred_id),
        "character_id": 42,
        "character_name": "Jane Capsuleer",
        "access_token": "access-token",
        "expires_at": 4600,
    }


def test_authorize_reads_json_from_stdin_when_requested(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Authorize should parse JSON from stdin when --from - is used."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None, credential_name: str | None
        ) -> object:
            calls["get_credential"] = {
                "credential_id": credential_id,
                "credential_name": credential_name,
            }
            return SimpleNamespace(credential_id=credential_id)

        def refresh_character(
            self,
            *,
            credential_id: UUID,
            character_id: int,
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
    monkeypatch.setattr(
        cli_helpers,
        "get_stdin",
        lambda: '{"credential_name": "stdin-credential", "ignored": true}',
    )

    authorize(
        ctx,
        json_args=Path("-"),
        credential_id=credential_id,
        character_id=84,
        min_seconds=180,
        quiet=True,
    )  # type: ignore[arg-type]

    payload = json.loads(capsys.readouterr().out)

    assert calls["get_credential"] == {
        "credential_id": credential_id,
        "credential_name": "stdin-credential",
    }
    assert calls["refresh_character"] == {
        "credential_id": credential_id,
        "character_id": 84,
        "min_seconds": 180,
    }
    assert payload["credential_id"] == str(credential_id)
    assert payload["character_id"] == 84


def test_authorize_writes_authorized_json_to_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Authorize should write the payload to the requested file path."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("cccccccc-cccc-cccc-cccc-cccccccccccc")
    input_path = tmp_path / "authorize-args.json"
    input_path.write_text(
        json.dumps({"credential_name": "file-credential", "character_id": 7}),
        encoding="utf-8",
    )
    output_path = tmp_path / "authorized.json"
    output_path.write_text("old payload", encoding="utf-8")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None, credential_name: str | None
        ) -> object:
            calls["get_credential"] = {
                "credential_id": credential_id,
                "credential_name": credential_name,
            }
            return SimpleNamespace(credential_id=credential_id)

        def refresh_character(
            self,
            *,
            credential_id: UUID,
            character_id: int,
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

    authorize(
        ctx,
        json_args=input_path,
        file_out=output_path,
        credential_id=credential_id,
        character_id=7,
        min_seconds=240,
        overwrite=True,
        quiet=True,
    )  # type: ignore[arg-type]

    payload = json.loads(output_path.read_text(encoding="utf-8"))

    assert calls["get_credential"] == {
        "credential_id": credential_id,
        "credential_name": "file-credential",
    }
    assert calls["refresh_character"] == {
        "credential_id": credential_id,
        "character_id": 7,
        "min_seconds": 240,
    }
    assert payload == {
        "credential_id": str(credential_id),
        "character_id": 7,
        "character_name": "Jane Capsuleer",
        "access_token": "access-token",
        "expires_at": 4600,
    }


def test_authorize_reports_saved_output_path_when_not_quiet(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Authorize should print the saved file path when writing output."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("dddddddd-dddd-dddd-dddd-dddddddddddd")
    output_path = tmp_path / "authorized.json"
    printed: list[object] = []
    console_kwargs: list[dict[str, object]] = []

    class FakeConsole:
        def __init__(self, **kwargs: object) -> None:
            console_kwargs.append(dict(kwargs))

        def print(self, message: object) -> None:
            printed.append(message)

    class FakeManager:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None, credential_name: str | None
        ) -> object:
            return SimpleNamespace(credential_id=credential_id)

        def refresh_character(
            self,
            *,
            credential_id: UUID,
            character_id: int,
            min_seconds: int,
        ) -> AuthorizedCharacter:
            return _make_character(
                credential_id=credential_id, character_id=character_id
            )

    monkeypatch.setattr(authorize_module, "Console", FakeConsole)
    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    authorize(
        ctx,
        credential_id=credential_id,
        character_id=9,
        file_out=output_path,
        overwrite=True,
        quiet=False,
    )  # type: ignore[arg-type]

    assert console_kwargs == [{"stderr": True}]
    assert printed == [f"AuthorizedDict saved to {output_path}"]
