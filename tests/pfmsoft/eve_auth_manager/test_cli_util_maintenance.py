"""Tests for the explicit database maintenance commands."""

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.util.maintenance as maintenance_cli
from pfmsoft.eve_auth_manager.cli import main_typer


def _disable_logging(*, log_dir: Path, log_level: str = "INFO") -> None:
    pass


def test_check_reports_result_even_when_quiet(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Integrity check results remain visible with quiet enabled."""
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    with closing(sqlite3.connect(tmp_path / "eve_auth_manager.sqlite")) as connection:
        connection.execute("CREATE TABLE sample (value TEXT)")
    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "util", "check", "--quiet"],
    )

    assert result.exit_code == 0, result.output
    assert result.stdout.strip() == "ok"
    assert result.stderr == ""


def test_check_reports_all_integrity_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Integrity errors are shown and result in a failing exit status."""
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    monkeypatch.setattr(
        maintenance_cli, "check_database", lambda path: ["first error", "second error"]
    )
    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "util", "check", "--quiet"],
    )

    assert result.exit_code != 0
    assert "first error" in result.stderr
    assert "second error" in result.stderr


@pytest.mark.parametrize("command", ["check", "vacuum"])
def test_maintenance_reports_missing_database_even_when_quiet(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    """Errors are visible and no database is created when one is missing."""
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "util", command, "--quiet"],
    )

    assert result.exit_code != 0
    assert "failed" in result.stderr.lower()
    assert not (tmp_path / "eve_auth_manager.sqlite").exists()


def test_vacuum_succeeds_without_network(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Vacuum runs against the configured database without OAuth initialization."""
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    with closing(sqlite3.connect(tmp_path / "eve_auth_manager.sqlite")) as connection:
        connection.execute("CREATE TABLE sample (value TEXT)")

    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "util", "vacuum", "--quiet"],
    )

    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    assert result.stderr == ""


@pytest.mark.parametrize("command", ["check", "vacuum"])
def test_maintenance_reports_invalid_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    """Malformed database files are reported as failures without success output."""
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    path = tmp_path / "eve_auth_manager.sqlite"
    path.write_bytes(b"not a sqlite database")

    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "util", command, "--quiet"],
    )

    assert result.exit_code != 0
    assert "failed" in result.stderr.lower()
    assert result.stdout == ""
    assert path.read_bytes() == b"not a sqlite database"
