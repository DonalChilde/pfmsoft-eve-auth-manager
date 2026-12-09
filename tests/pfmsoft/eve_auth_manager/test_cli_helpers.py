"""Tests for shared CLI helper functions."""

from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest
import typer
from pydantic import ValidationError

import pfmsoft.eve_auth_manager.cli.helpers as cli_helpers
from pfmsoft.eve_auth_manager.cli.helpers import (
    get_auth_manager_settings_from_context,
    get_stdin,
)
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings


def test_get_auth_manager_settings_from_context_returns_stored_settings() -> None:
    """Context helper should return the stored settings object unchanged."""
    settings = EveAuthManagerSettings(
        application_directory=Path("/tmp"),
        authorization_database_path=Path("/tmp/auth.db"),
        logging_directory=Path("/tmp/logs"),
    )
    ctx = SimpleNamespace(obj={SETTINGS_KEY: settings})

    result = get_auth_manager_settings_from_context(ctx)  # type: ignore[arg-type]

    assert result is settings


@pytest.mark.parametrize("obj", [None, {}, {"other-key": object()}])
def test_get_auth_manager_settings_from_context_requires_expected_key(
    obj: object,
) -> None:
    """Context helper should fail when settings are missing from context.obj."""
    ctx = SimpleNamespace(obj=obj)

    with pytest.raises(ValueError, match="Auth Manager settings not found"):
        get_auth_manager_settings_from_context(ctx)  # type: ignore[arg-type]


def test_get_stdin_returns_redirected_input(monkeypatch: pytest.MonkeyPatch) -> None:
    """stdin helper should read piped input when stdin is non-interactive."""

    class FakeStdin:
        def isatty(self) -> bool:
            return False

        def read(self) -> str:
            return '{"hello": "world"}'

    monkeypatch.setattr(cli_helpers.sys, "stdin", FakeStdin())

    assert get_stdin() == '{"hello": "world"}'


def test_get_stdin_rejects_interactive_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """stdin helper should fail when called without piped or redirected input."""

    class FakeStdin:
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr(cli_helpers.sys, "stdin", FakeStdin())

    with pytest.raises(
        typer.BadParameter, match="Provide a file path or pipe data via stdin"
    ):
        get_stdin()


def test_read_input_text_reports_file_access_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Unreadable input files produce a usage error with the OS reason."""
    path = tmp_path / "input.json"

    def deny_read(self: Path, *, encoding: str | None = None) -> str:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_text", deny_read)
    with pytest.raises(typer.BadParameter, match="Permission denied"):
        cli_helpers.read_input_text(path)


@pytest.mark.parametrize(
    ("credential_id", "credential_name"),
    [
        (UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), None),
        (None, "main"),
        (UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), "main"),
    ],
)
def test_require_credential_selector_accepts_valid_options(
    credential_id: UUID | None, credential_name: str | None
) -> None:
    """Either credential selector, or both, satisfies CLI validation."""
    cli_helpers.require_credential_selector(
        credential_id=credential_id, credential_name=credential_name
    )


def test_require_credential_selector_rejects_missing_options() -> None:
    """No selector produces a usage error."""
    with pytest.raises(typer.BadParameter, match="Either --credential-id"):
        cli_helpers.require_credential_selector(
            credential_id=None, credential_name=None
        )


def test_validate_output_path_handles_stdout_and_existing_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Dash denotes stdout even if a file named dash exists."""
    monkeypatch.chdir(tmp_path)
    Path("-").write_text("unchanged", encoding="utf-8")
    destination = tmp_path / "report.md"
    assert cli_helpers.validate_output_path(None, overwrite=False) is None
    assert cli_helpers.validate_output_path(Path("-"), overwrite=False) is None
    assert cli_helpers.validate_output_path(destination, overwrite=False) == destination
    destination.write_text("unchanged", encoding="utf-8")
    with pytest.raises(typer.BadParameter, match="already exists"):
        cli_helpers.validate_output_path(destination, overwrite=False)
    assert cli_helpers.validate_output_path(destination, overwrite=True) == destination


def test_format_input_validation_error_omits_untrusted_details() -> None:
    """Unrecognized locations and custom messages cannot leak input values."""
    error = ValidationError.from_exception_data(
        "Input",
        [
            {
                "type": "value_error",
                "loc": ("private-marker",),
                "input": "private-marker",
                "ctx": {"error": ValueError("private-marker")},
            }
        ],
    )
    result = cli_helpers.format_input_validation_error(
        error, fields=frozenset({"name"})
    )
    assert result == "input: Invalid value"
    assert "private-marker" not in result
