"""Tests for the standalone main Typer entrypoint."""

from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.main_typer as main_typer
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings


def test_default_options_initializes_context_and_logging(
    monkeypatch,
    tmp_path: Path,
) -> None:
    """Default callback should store settings and initialize logging."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    ctx = SimpleNamespace(obj=None)
    calls: dict[str, object] = {}

    monkeypatch.setattr(
        main_typer, "get_settings", lambda application_directory: settings
    )
    monkeypatch.setattr(
        main_typer,
        "setup_logging",
        lambda *, log_dir: calls.__setitem__("log_dir", log_dir),
    )
    monkeypatch.setattr(
        main_typer.logger,
        "info",
        lambda message: calls.__setitem__("message", message),
    )

    main_typer.default_options(ctx)  # type: ignore[arg-type]

    assert ctx.obj == {SETTINGS_KEY: settings}
    assert calls["log_dir"] == settings.logging_directory
    assert "Starting" in str(calls["message"])
    assert "with settings:" in str(calls["message"])


def test_main_app_help_lists_top_level_command_groups(
    monkeypatch, tmp_path: Path
) -> None:
    """Top-level help should expose the standalone command groups."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    runner = CliRunner()

    monkeypatch.setattr(
        main_typer, "get_settings", lambda application_directory: settings
    )
    monkeypatch.setattr(main_typer, "setup_logging", lambda *, log_dir: None)
    monkeypatch.setattr(main_typer.logger, "info", lambda message: None)

    result = runner.invoke(main_typer.app, ["--help"])

    assert result.exit_code == 0
    assert "authorize" in result.stdout
    assert "credentials" in result.stdout
    assert "characters" in result.stdout
    assert "util" in result.stdout


@pytest.mark.parametrize("group", ["credentials", "characters"])
def test_list_replaces_display_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, group: str
) -> None:
    """Only the canonical list command is registered."""
    monkeypatch.setattr(main_typer, "setup_logging", lambda *, log_dir: None)
    runner = CliRunner()
    common = ["--application-directory", str(tmp_path), group]
    listing = runner.invoke(main_typer.app, [*common, "list", "--help"])
    legacy = runner.invoke(main_typer.app, [*common, "display", "--help"])
    assert listing.exit_code == 0, listing.output
    assert legacy.exit_code != 0


@pytest.mark.parametrize(
    "command",
    [
        ["authorize"],
        ["credentials", "list"],
        ["characters", "add"],
        ["characters", "list"],
        ["characters", "refresh"],
        ["characters", "revoke"],
    ],
)
def test_credential_selectors_use_canonical_options(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: list[str]
) -> None:
    """All selector-bearing commands expose the same canonical option names."""
    monkeypatch.setattr(main_typer, "setup_logging", lambda *, log_dir: None)
    runner = CliRunner()
    args = ["--application-directory", str(tmp_path), *command]
    result = runner.invoke(main_typer.app, [*args, "--help"], terminal_width=200)
    assert result.exit_code == 0, result.output
    assert "--credential-id" in result.stdout
    assert "--credential-name" in result.stdout
    assert "--cred-id" not in result.stdout
    assert "--cred-name" not in result.stdout
    legacy = runner.invoke(main_typer.app, [*args, "--cred-name", "main"])
    assert legacy.exit_code != 0
    assert "No such option" in legacy.output


def test_application_directory_option_overrides_environment_and_dotenv(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The CLI directory overrides environment and dotenv settings."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY", str(tmp_path / "env")
    )
    (tmp_path / ".env").write_text(
        f"PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY={tmp_path / 'dotenv'}\n"
    )
    monkeypatch.setattr(main_typer, "setup_logging", lambda *, log_dir: None)
    runner = CliRunner()

    result = runner.invoke(
        main_typer.app, ["--application-directory", "cli", "version"]
    )

    assert result.exit_code == 0, result.output
    assert str(tmp_path / "cli" / "eve_auth_manager.sqlite") in result.stdout
    assert (tmp_path / "cli" / "logs").is_dir()
    assert not (tmp_path / "env").exists()
    assert not (tmp_path / "dotenv").exists()


def test_application_directory_environment_overrides_dotenv(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The environment setting overrides the dotenv setting."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY", "env")
    (tmp_path / ".env").write_text(
        "PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY=dotenv\n"
    )
    monkeypatch.setattr(main_typer, "setup_logging", lambda *, log_dir: None)

    result = CliRunner().invoke(main_typer.app, ["version"])

    assert result.exit_code == 0, result.output
    assert str(tmp_path / "env" / "eve_auth_manager.sqlite") in result.stdout
    assert (tmp_path / "env" / "logs").is_dir()
    assert not (tmp_path / "dotenv").exists()


def test_application_directory_uses_dotenv_without_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The dotenv setting applies when the environment has no override."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY", raising=False)
    (tmp_path / ".env").write_text(
        "PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY=dotenv\n"
    )
    monkeypatch.setattr(main_typer, "setup_logging", lambda *, log_dir: None)

    result = CliRunner().invoke(main_typer.app, ["version"])

    assert result.exit_code == 0, result.output
    assert str(tmp_path / "dotenv" / "eve_auth_manager.sqlite") in result.stdout
    assert (tmp_path / "dotenv" / "logs").is_dir()


def test_application_directory_dotenv_dev_overrides_dotenv(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A local development dotenv file takes precedence over the base dotenv."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY", raising=False)
    (tmp_path / ".env").write_text(
        "PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY=dotenv\n"
    )
    (tmp_path / ".env.dev").write_text(
        "PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY=dotenv-dev\n"
    )
    monkeypatch.setattr(main_typer, "setup_logging", lambda *, log_dir: None)

    result = CliRunner().invoke(main_typer.app, ["version"])

    assert result.exit_code == 0, result.output
    assert str(tmp_path / "dotenv-dev" / "eve_auth_manager.sqlite") in result.stdout
    assert not (tmp_path / "dotenv").exists()


def test_application_directory_rejects_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A file cannot be used as the application directory."""
    path = tmp_path / "file"
    path.write_text("not a directory")
    monkeypatch.setattr(main_typer, "setup_logging", lambda *, log_dir: None)

    result = CliRunner().invoke(
        main_typer.app, ["--application-directory", str(path), "version"]
    )

    assert result.exit_code != 0
    assert "not a directory" in result.output
