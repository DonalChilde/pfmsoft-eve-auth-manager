"""Tests for the reset CLI command."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import typer
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.main_typer as main_typer
import pfmsoft.eve_auth_manager.cli.util.reset as reset_module
from pfmsoft.eve_auth_manager.cli.util.reset import reset_database
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings


def _make_context(tmp_path: Path) -> SimpleNamespace:
    """Build a minimal context object with configured settings."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    return SimpleNamespace(obj={SETTINGS_KEY: settings})


def test_reset_database_rejects_quiet_without_force() -> None:
    """Quiet mode should require force mode before any destructive action."""
    ctx = SimpleNamespace(obj=None)

    with pytest.raises(typer.BadParameter, match="Cannot use --quiet without --force"):
        reset_database(ctx, force=False, quiet=True)  # type: ignore[arg-type]


def test_reset_database_force_recreates_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Forced reset should delete and recreate the database without prompting."""
    ctx = _make_context(tmp_path)
    reset = MagicMock()
    monkeypatch.setattr(reset_module.maintenance, "reset_database", reset)
    monkeypatch.setattr(
        reset_module.typer, "confirm", MagicMock(side_effect=AssertionError)
    )

    with pytest.raises(typer.Exit):
        reset_database(ctx, force=True, quiet=True)  # type: ignore[arg-type]

    reset.assert_called_once_with(tmp_path / "auth.db")


def test_reset_database_aborts_when_confirmation_declined(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Prompted reset should exit cleanly without deleting when declined."""
    ctx = _make_context(tmp_path)
    db_path = tmp_path / "auth.db"
    db_path.write_text("placeholder", encoding="utf-8")

    reset = MagicMock()
    monkeypatch.setattr(reset_module.maintenance, "reset_database", reset)
    monkeypatch.setattr(reset_module.typer, "confirm", MagicMock(return_value=False))

    with pytest.raises(typer.Exit) as exc_info:
        reset_database(ctx, force=False, quiet=False)  # type: ignore[arg-type]

    assert exc_info.value.exit_code in (None, 0)
    assert db_path.exists()
    reset.assert_not_called()


def test_reset_database_recreates_database_after_confirmation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Prompted reset should delete and recreate the database after confirmation."""
    ctx = _make_context(tmp_path)
    db_path = tmp_path / "auth.db"
    db_path.write_text("placeholder", encoding="utf-8")
    reset = MagicMock()
    monkeypatch.setattr(reset_module.typer, "confirm", MagicMock(return_value=True))
    monkeypatch.setattr(reset_module.maintenance, "reset_database", reset)

    with pytest.raises(typer.Exit) as exc_info:
        reset_database(ctx, force=False, quiet=False)  # type: ignore[arg-type]

    assert exc_info.value.exit_code in (None, 0)
    reset.assert_called_once_with(db_path)


def test_reset_database_propagates_reset_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Reset errors do not result in a successful CLI exit."""
    reset = MagicMock(side_effect=RuntimeError("reset failed"))
    monkeypatch.setattr(reset_module.maintenance, "reset_database", reset)

    with pytest.raises(RuntimeError, match="reset failed"):
        reset_database(_make_context(tmp_path), force=True, quiet=True)  # type: ignore[arg-type]


@pytest.mark.parametrize(("response", "expected_calls"), [("n\n", 0), ("y\n", 1)])
def test_reset_cli_confirmation_controls_reset(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    response: str,
    expected_calls: int,
) -> None:
    """The actual CLI resets only after interactive approval."""
    reset = MagicMock()
    monkeypatch.setattr(reset_module.maintenance, "reset_database", reset)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())

    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "util", "reset"],
        input=response,
    )

    assert result.exit_code == 0, result.output
    assert reset.call_count == expected_calls
    if expected_calls:
        reset.assert_called_once_with(tmp_path / "eve_auth_manager.sqlite")
