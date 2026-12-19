"""Tests for the ESI name-lookup CLI."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import typer
from httpx2 import ConnectError
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.util.name_lookup as lookup_cli
import pfmsoft.eve_auth_manager.name_lookup as lookup_service
from pfmsoft.eve_auth_manager.cli import app as embedded_app
from pfmsoft.eve_auth_manager.cli import main_typer
from pfmsoft.eve_auth_manager.name_lookup import NameLookupResult


def _disable_logging(*, log_dir: Path, log_level: str = "INFO") -> None:
    pass


def _empty_lookup(names: list[str]) -> NameLookupResult:
    return {}


def test_lookup_cli_returns_json_and_keeps_status_on_stderr(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The utility command emits structured entity results to stdout."""
    expected: NameLookupResult = {
        "characters": [{"id": 123, "name": "Jane Capsuleer"}],
        "inventory_types": [{"id": 34, "name": "Tritanium"}],
    }
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)

    def fake_lookup(names: list[str]) -> NameLookupResult:
        assert names == ["Jane Capsuleer", "Tritanium"]
        return expected

    monkeypatch.setattr(lookup_cli, "lookup_names", fake_lookup)

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "util",
            "name-lookup",
            "--name",
            "Jane Capsuleer",
            "--name",
            "Tritanium",
        ],
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == expected
    assert "Searching" in result.stderr


def test_lookup_cli_empty_result_is_json_even_when_quiet(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Quiet suppresses status, not the empty result."""
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    monkeypatch.setattr(lookup_cli, "lookup_names", _empty_lookup)
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "util",
            "name-lookup",
            "--name",
            "Missing",
            "--quiet",
        ],
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {}
    assert result.stderr == ""


def test_lookup_cli_refuses_existing_output_before_network(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Without overwrite, lookup rejects an existing output file before ESI."""
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    output = tmp_path / "output.json"
    output.write_text("unchanged")

    def unexpected_lookup(names: list[str]) -> NameLookupResult:
        pytest.fail("Lookup should not run when the output file already exists")

    monkeypatch.setattr(lookup_cli, "lookup_names", unexpected_lookup)
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "util",
            "name-lookup",
            "--name",
            "Tritanium",
            "--to",
            str(output),
        ],
    )

    assert result.exit_code != 0
    assert "already exists" in result.output
    assert output.read_text() == "unchanged"


def test_lookup_cli_is_not_in_character_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The old character-only command name is not registered."""
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "characters",
            "search",
            "--name",
            "Tritanium",
        ],
    )
    assert result.exit_code != 0
    assert "No such command" in result.output


def test_lookup_cli_overwrites_file_only_when_requested(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The overwrite flag allows a JSON result to replace an existing file."""
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    monkeypatch.setattr(lookup_cli, "lookup_names", _empty_lookup)
    output = tmp_path / "output.json"
    output.write_text("old")

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "util",
            "name-lookup",
            "--name",
            "Missing",
            "--to",
            str(output),
            "--overwrite",
            "--quiet",
        ],
    )

    assert result.exit_code == 0, result.output
    assert json.loads(output.read_text()) == {}
    assert result.stdout == ""
    assert result.stderr == ""


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        ("http", "connection refused"),
        ("json", "invalid JSON response"),
        ("shape", "invalid response format"),
    ],
)
@pytest.mark.parametrize("quiet", [False, True])
@pytest.mark.parametrize("to_file", [False, True])
def test_lookup_cli_reports_esi_failures_without_output(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    failure: str,
    message: str,
    quiet: bool,
    to_file: bool,
) -> None:
    """HTTP and invalid response failures are visible without producing results."""
    client = MagicMock()
    client.__enter__.return_value = client
    response = client.post.return_value
    if failure == "http":
        response.raise_for_status.side_effect = ConnectError("connection refused")
    elif failure == "json":
        response.json.side_effect = json.JSONDecodeError("bad", "private-marker", 0)
    else:
        response.json.return_value = {"characters": [{"id": "private-marker"}]}
    monkeypatch.setattr(
        lookup_service, "client_manager", MagicMock(return_value=client)
    )
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)
    output = tmp_path / "output.json"
    output.write_text("unchanged", encoding="utf-8")
    args = [
        "--application-directory",
        str(tmp_path),
        "util",
        "name-lookup",
        "--name",
        "Tritanium",
    ]
    if to_file:
        args.extend(["--to", str(output), "--overwrite"])
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert message in result.stderr
    assert "private-marker" not in result.stderr
    assert result.stdout == ""
    assert output.read_text(encoding="utf-8") == "unchanged"
    client.__exit__.assert_called_once()


def test_lookup_cli_preserves_unexpected_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Unexpected exceptions are not converted into ESI lookup errors."""
    error = RuntimeError("unexpected failure")
    client = MagicMock()
    client.__enter__.return_value = client
    client.post.side_effect = error
    monkeypatch.setattr(
        lookup_service, "client_manager", MagicMock(return_value=client)
    )
    monkeypatch.setattr(main_typer, "setup_logging", _disable_logging)

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "util",
            "name-lookup",
            "--name",
            "Tritanium",
            "--quiet",
        ],
    )

    assert result.exception is error
    assert result.stdout == ""
    client.__exit__.assert_called_once()


def test_name_lookup_is_available_in_embedded_command_tree(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Embedding hosts can use lookup without standalone initialization."""
    host = typer.Typer()
    host.add_typer(embedded_app)
    monkeypatch.setattr(lookup_cli, "lookup_names", _empty_lookup)
    result = CliRunner().invoke(host, ["util", "name-lookup", "--name", "Missing"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {}
