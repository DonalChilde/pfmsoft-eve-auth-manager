"""Tests for config-only CLI reset."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.settings as settings_module
from pfmsoft.eve_auth_manager.cli import main_typer
from pfmsoft.eve_auth_manager.settings import get_config_path, get_settings


def test_config_reset_can_replace_malformed_toml_without_touching_other_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Forced reset backs up malformed TOML without initializing logs or DB."""
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)
    settings = get_settings(tmp_path, load_config=False)
    config_path = get_config_path(settings)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text("invalid = [", encoding="utf-8")
    database_path = settings.authorization_database_path
    database_path.write_bytes(b"database")

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "util",
            "config",
            "reset",
            "--force",
        ],
    )

    assert result.exit_code == 0, result.output
    backups = list(tmp_path.glob("config.*.toml.bak"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == "invalid = ["
    assert (
        config_path.read_text(encoding="utf-8")
        == (settings_module._load_default_config()[0])
    )
    assert database_path.read_bytes() == b"database"
    assert not settings.logging_directory.exists()


def test_config_reset_confirmation_decline_preserves_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Declining config reset leaves the source file untouched."""
    config_path = tmp_path / "config.toml"
    config_path.write_text("setting = true\n", encoding="utf-8")

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "util",
            "config",
            "reset",
        ],
        input="n\n",
    )

    assert result.exit_code == 0, result.output
    assert config_path.read_text(encoding="utf-8") == "setting = true\n"
    assert not list(tmp_path.glob("config.*.toml.bak"))
