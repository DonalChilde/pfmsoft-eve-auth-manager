"""Tests for the standalone main Typer entrypoint."""

import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import UUID

import pytest
import typer
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.authorize as authorize_module
import pfmsoft.eve_auth_manager.cli.characters.add as characters_add
import pfmsoft.eve_auth_manager.cli.characters.list as characters_list
import pfmsoft.eve_auth_manager.cli.characters.refresh as characters_refresh
import pfmsoft.eve_auth_manager.cli.characters.revoke as characters_revoke
import pfmsoft.eve_auth_manager.cli.credentials.add as credentials_add
import pfmsoft.eve_auth_manager.cli.credentials.list as credentials_list
import pfmsoft.eve_auth_manager.cli.credentials.remove as credentials_remove
import pfmsoft.eve_auth_manager.cli.helpers as cli_helpers
import pfmsoft.eve_auth_manager.cli.util as util_cli
import pfmsoft.eve_auth_manager.cli.util.name_lookup as lookup_cli
import pfmsoft.eve_auth_manager.service as service_module
from pfmsoft.eve_auth_manager.cli import app as embedded_app
from pfmsoft.eve_auth_manager.cli import main_typer
from pfmsoft.eve_auth_manager.models import (
    AuthCredential,
    AuthorizedCharacter,
    OauthToken,
)
from pfmsoft.eve_auth_manager.protocols import (
    CharacterNotFoundError,
    CharactersNotFoundError,
    CredentialNotFoundError,
)
from pfmsoft.eve_auth_manager.service import EveAuthManager
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings


def test_default_options_initializes_context_and_logging(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    typer_context: typer.Context,
) -> None:
    """Default callback should store settings and initialize logging."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    ctx = typer_context
    ctx.invoked_subcommand = "credentials"
    calls: dict[str, object] = {}

    monkeypatch.setattr(
        main_typer, "get_settings", lambda application_directory, **kwargs: settings
    )
    initialize = MagicMock(return_value=settings)
    monkeypatch.setattr(main_typer, "initialize_app", initialize)
    monkeypatch.setattr(
        main_typer,
        "setup_logging",
        lambda *, log_dir, log_level: (
            calls.__setitem__("log_dir", log_dir),
            calls.__setitem__("log_level", log_level),
        ),
    )
    monkeypatch.setattr(
        main_typer.logger,
        "info",
        lambda message: calls.__setitem__("message", message),
    )

    main_typer.default_options(ctx)

    assert ctx.obj == {SETTINGS_KEY: settings, "_eve_auth_manager_standalone": True}
    initialize.assert_called_once_with(settings)
    assert calls["log_dir"] == settings.logging_directory
    assert calls["log_level"] == "INFO"
    assert "Starting" in str(calls["message"])
    assert "with settings:" in str(calls["message"])


def test_main_app_help_lists_top_level_command_groups(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Top-level help should expose the standalone command groups."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    runner = CliRunner()

    monkeypatch.setattr(
        main_typer, "get_settings", lambda application_directory, **kwargs: settings
    )
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)
    monkeypatch.setattr(main_typer.logger, "info", lambda message: None)

    result = runner.invoke(main_typer.app, ["--help"])

    assert result.exit_code == 0
    assert "authorize" in result.stdout
    assert "credentials" in result.stdout
    assert "characters" in result.stdout
    assert "util" in result.stdout


@pytest.mark.parametrize(
    ("command", "warnings"),
    [
        (["credentials", "remove"], ["revokes", "without confirmation"]),
        (["credentials", "list"], ["client secret"]),
        (["characters", "list"], ["access and refresh tokens"]),
        (["authorize"], ["access token", "protect"]),
        (
            ["characters", "refresh"],
            ["earlier updates", "stored token unusable"],
        ),
        (
            ["characters", "revoke"],
            ["revoked and removed locally", "revoked a token remotely"],
        ),
    ],
)
def test_command_help_warns_about_sensitive_operations(
    command: list[str], warnings: list[str], tmp_path: Path
) -> None:
    """Command help calls out destructive actions and secret-bearing reports."""
    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), *command, "--help"],
    )

    assert result.exit_code == 0
    help_text = " ".join(result.stdout.lower().split())
    for warning in warnings:
        assert warning in help_text


@pytest.mark.parametrize(
    ("command", "details"),
    [
        (
            ["authorize"],
            [
                "credential selector",
                "cli options or --from json",
                "corresponding json fields",
                "id comes from json",
                "name comes from a cli option",
                "refresh when the remaining token lifetime is below",
                "character id is required via cli or --from json",
            ],
        ),
        (["credentials", "add"], ["description field is required"]),
        (
            ["characters", "add"],
            [
                "registered callback url",
                "plain http",
                "no tls",
                "without a local record",
            ],
        ),
        (
            ["characters", "refresh"],
            ["for values 0 through 1200", "use -1 to force a refresh"],
        ),
        (
            ["characters", "revoke"],
            [
                "declining confirmation exits nonzero",
                "empty revocation result exits successfully",
            ],
        ),
        (
            ["characters", "example"],
            ["one of --credential-id or --credential-name is required"],
        ),
        (
            ["util", "config", "reset"],
            ["existing config is backed up", "even with --force"],
        ),
    ],
)
def test_command_help_explains_operation_requirements(
    command: list[str], details: list[str], tmp_path: Path
) -> None:
    """Command help explains input, refresh, callback, and backup requirements."""
    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), *command, "--help"],
    )

    assert result.exit_code == 0
    help_text = " ".join(result.stdout.lower().split())
    for detail in details:
        assert detail in help_text


def test_character_add_help_shows_browser_disable_option_at_standard_width(
    tmp_path: Path,
) -> None:
    """Character add help shows the full browser-disable option at 80 columns."""
    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "characters", "add", "--help"],
        terminal_width=80,
    )

    assert result.exit_code == 0
    assert "--no-browser-auto-open" in result.stdout


def test_util_initialization_replaces_context_with_reloaded_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, typer_context: typer.Context
) -> None:
    """Utility commands should receive config-derived settings after initialization."""
    original = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    reloaded = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
        log_level="ERROR",
    )
    ctx = typer_context
    ctx.obj = {SETTINGS_KEY: original, "_eve_auth_manager_standalone": True}
    ctx.invoked_subcommand = "check"
    monkeypatch.setattr(util_cli, "initialize_app", MagicMock(return_value=reloaded))
    monkeypatch.setattr(util_cli, "setup_logging", MagicMock())
    monkeypatch.setattr(util_cli.logger, "info", MagicMock())

    util_cli.initialize_standalone_util(ctx)

    assert ctx.obj[SETTINGS_KEY] is reloaded


def test_version_command_resolves_settings_without_initializing_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Settings inspection does not create config, app, or log files."""
    setup_logging = MagicMock()
    monkeypatch.setattr(main_typer, "setup_logging", setup_logging)
    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "version"],
    )

    assert result.exit_code == 0, result.output
    assert not list(tmp_path.iterdir())
    setup_logging.assert_not_called()


@pytest.mark.parametrize(
    "arguments",
    [
        ["--version"],
        ["--application-directory", "/path/that/does/not/need/to/exist", "--version"],
    ],
)
def test_version_flag_exits_before_settings_initialization(
    monkeypatch: pytest.MonkeyPatch, arguments: list[str]
) -> None:
    """The eager version flag should not inspect or initialize application state."""
    get_settings = MagicMock()
    initialize_app = MagicMock()
    setup_logging = MagicMock()
    monkeypatch.setattr(main_typer, "get_settings", get_settings)
    monkeypatch.setattr(main_typer, "initialize_app", initialize_app)
    monkeypatch.setattr(main_typer, "setup_logging", setup_logging)

    result = CliRunner().invoke(main_typer.app, arguments)

    assert result.exit_code == 0
    assert result.stdout == f"{main_typer.__app_name__} {main_typer.__version__}\n"
    get_settings.assert_not_called()
    initialize_app.assert_not_called()
    setup_logging.assert_not_called()


def test_operational_command_initializes_configuration(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Operational standalone commands explicitly initialize the app."""
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "credentials",
            "list",
            "--help",
        ],
    )

    assert result.exit_code == 0, result.output
    assert (tmp_path / "config.toml").is_file()
    assert (tmp_path / "logs").is_dir()


@pytest.mark.parametrize("group", ["credentials", "characters"])
def test_list_replaces_display_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, group: str
) -> None:
    """Only the canonical list command is registered."""
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)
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
        ["characters", "example", "--character-id", "42"],
        ["characters", "list"],
        ["characters", "refresh"],
        ["characters", "revoke"],
    ],
)
def test_credential_selectors_use_canonical_options(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: list[str]
) -> None:
    """All selector-bearing commands expose the same canonical option names."""
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)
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


@pytest.mark.parametrize(
    ("command", "module"),
    [
        (["authorize", "--character-id", "42"], authorize_module),
        (["characters", "add", "--character-id", "42"], characters_add),
        (["characters", "list", "--character-id", "42"], characters_list),
        (["characters", "refresh", "--character-id", "42"], characters_refresh),
        (
            ["characters", "revoke", "--character-id", "42", "--force"],
            characters_revoke,
        ),
    ],
)
@pytest.mark.parametrize("quiet", [False, True])
def test_missing_credential_selectors_are_usage_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    command: list[str],
    module: object,
    quiet: bool,
) -> None:
    """Missing selectors produce visible usage errors without opening the service."""
    service = MagicMock()
    monkeypatch.setattr(module, "EveAuthManager", service)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = ["--application-directory", str(tmp_path), *command]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args, terminal_width=200)

    assert result.exit_code == 2, result.output
    assert (
        "Either --credential-id or --credential-name must be provided." in result.stderr
    )
    assert result.stdout == ""
    service.assert_not_called()


@pytest.mark.parametrize("quiet", [False, True])
def test_character_add_reports_missing_credential(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, quiet: bool
) -> None:
    """Missing credentials are visible without starting the browser or callback."""
    fake_manager = MagicMock()
    fake_manager.__enter__.return_value = fake_manager
    error = CredentialNotFoundError(credential_name="[missing]")
    fake_manager.get_credential.side_effect = error
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=fake_manager)
    )
    browser = MagicMock()
    callback = MagicMock()
    monkeypatch.setattr(characters_add.webbrowser, "open", browser)
    monkeypatch.setattr(
        characters_add, "start_web_server_and_listen_for_code", callback
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        "add",
        "--character-id",
        "42",
        "--credential-name",
        "[missing]",
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert str(error) in result.stderr
    assert result.stdout == ""
    fake_manager.__exit__.assert_called_once()
    browser.assert_not_called()
    callback.assert_not_called()


def test_character_add_does_not_convert_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Unexpected service errors remain distinguishable from lookup failures."""
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    error = RuntimeError("unexpected failure")
    fake_service.authorize_character.side_effect = error
    monkeypatch.setattr(
        characters_add, "EveAuthManager", MagicMock(return_value=fake_service)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "characters",
            "add",
            "--character-id",
            "42",
            "--credential-name",
            "main",
            "--quiet",
        ],
    )

    assert result.exception is error
    assert result.stdout == ""
    fake_service.__exit__.assert_called_once()


@pytest.mark.parametrize(
    ("command", "module", "failing_method", "error_kind"),
    [
        ("list", characters_list, "get_credential", "credential"),
        ("refresh", characters_refresh, "get_credential", "credential"),
        ("revoke", characters_revoke, "get_credential", "credential"),
        ("list", characters_list, "get_character", "character"),
        ("refresh", characters_refresh, "refresh_character", "character"),
        ("revoke", characters_revoke, "list_character_identities", "credential"),
        ("revoke", characters_revoke, "revoke_characters", "credential"),
        ("revoke", characters_revoke, "revoke_characters", "characters"),
    ],
)
@pytest.mark.parametrize("quiet", [False, True])
def test_character_commands_report_lookup_failures(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    command: str,
    module: ModuleType,
    failing_method: str,
    error_kind: str,
    quiet: bool,
) -> None:
    """Expected lookup failures are visible and do not produce result output."""
    credential_id = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    if error_kind == "credential":
        error = CredentialNotFoundError(credential_name="[missing]")
    elif error_kind == "character":
        error = CharacterNotFoundError(credential_id=credential_id, character_id=42)
    else:
        error = CharactersNotFoundError(credential_id=credential_id, character_ids=[42])
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    fake_service.get_credential.return_value = SimpleNamespace(
        credential_id=credential_id
    )
    fake_service.list_character_identities.return_value = [
        SimpleNamespace(character_id=42, character_name="Example")
    ]
    getattr(fake_service, failing_method).side_effect = error
    monkeypatch.setattr(module, "EveAuthManager", MagicMock(return_value=fake_service))
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    confirm = MagicMock()
    monkeypatch.setattr(characters_revoke.typer, "confirm", confirm)
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        command,
        "--credential-name",
        "[missing]",
        "--character-id",
        "42",
    ]
    output = tmp_path / "characters.md"
    output.write_text("unchanged", encoding="utf-8")
    if command == "list":
        args.extend(["--to", str(output), "--overwrite"])
    if command == "revoke" and failing_method == "revoke_characters":
        args.append("--force")
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert str(error) in result.stderr
    assert result.stdout == ""
    assert output.read_text(encoding="utf-8") == "unchanged"
    fake_service.__exit__.assert_called_once()
    assert fake_service.__exit__.call_args.args[1] is error
    confirm.assert_not_called()
    if failing_method != "revoke_characters":
        fake_service.revoke_characters.assert_not_called()


@pytest.mark.parametrize(
    ("command", "module"),
    [
        ("list", characters_list),
        ("refresh", characters_refresh),
        ("revoke", characters_revoke),
    ],
)
def test_character_commands_preserve_unexpected_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str, module: ModuleType
) -> None:
    """Unexpected errors must not be converted into lookup failures."""
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    error = RuntimeError("unexpected failure")
    fake_service.get_credential.side_effect = error
    monkeypatch.setattr(module, "EveAuthManager", MagicMock(return_value=fake_service))
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())

    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "characters",
            command,
            "--credential-name",
            "main",
            "--quiet",
        ],
    )

    assert result.exception is error
    assert result.stdout == ""
    fake_service.__exit__.assert_called_once()


@pytest.mark.parametrize("lookup", ["id", "name", "summary"])
@pytest.mark.parametrize("quiet", [False, True])
@pytest.mark.parametrize("to_file", [False, True])
def test_credentials_list_reports_missing_credentials(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    lookup: str,
    quiet: bool,
    to_file: bool,
) -> None:
    """Lookup failures do not print or overwrite a credential report."""
    credential_id = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    error = (
        CredentialNotFoundError(credential_name="[missing]")
        if lookup == "name"
        else CredentialNotFoundError(credential_id=credential_id)
    )
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    fake_service.list_credentials.return_value = [
        SimpleNamespace(credential_id=credential_id)
    ]
    if lookup == "summary":
        fake_service.count_authorized_characters.side_effect = error
    else:
        fake_service.get_credential.side_effect = error
    monkeypatch.setattr(
        credentials_list, "EveAuthManager", MagicMock(return_value=fake_service)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = ["--application-directory", str(tmp_path), "credentials", "list"]
    if lookup == "id":
        args.extend(["--credential-id", str(credential_id)])
    elif lookup == "name":
        args.extend(["--credential-name", "[missing]"])
    output = tmp_path / "credentials.md"
    output.write_text("unchanged", encoding="utf-8")
    if to_file:
        args.extend(["--to", str(output), "--overwrite"])
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert str(error) in result.stderr
    assert result.stdout == ""
    assert output.read_text(encoding="utf-8") == "unchanged"
    fake_service.__exit__.assert_called_once()
    assert fake_service.__exit__.call_args.args[1] is error


@pytest.mark.parametrize("missing", ["credential", "characters"])
@pytest.mark.parametrize("quiet", [False, True])
def test_credentials_remove_reports_missing_entities(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, missing: str, quiet: bool
) -> None:
    """Lookup errors during removal or associated revocation remain visible."""
    credential_id = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    error = (
        CredentialNotFoundError(credential_id=credential_id)
        if missing == "credential"
        else CharactersNotFoundError(credential_id=credential_id, character_ids=[42])
    )
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    fake_service.remove_credential.side_effect = error
    monkeypatch.setattr(
        credentials_remove, "EveAuthManager", MagicMock(return_value=fake_service)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = [
        "--application-directory",
        str(tmp_path),
        "credentials",
        "remove",
        str(credential_id),
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert str(error) in result.stderr
    assert result.stdout == ""
    fake_service.__exit__.assert_called_once()
    assert fake_service.__exit__.call_args.args[1] is error


@pytest.mark.parametrize(
    ("command", "module", "method"),
    [
        (["list", "--credential-name", "main"], credentials_list, "get_credential"),
        (
            ["remove", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"],
            credentials_remove,
            "remove_credential",
        ),
    ],
)
def test_credential_commands_preserve_unexpected_failures(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    command: list[str],
    module: ModuleType,
    method: str,
) -> None:
    """Unexpected service errors are not converted into lookup failures."""
    fake_service = MagicMock(spec=EveAuthManager)
    fake_service.__enter__.return_value = fake_service
    error = RuntimeError("unexpected failure")
    getattr(fake_service, method).side_effect = error
    monkeypatch.setattr(module, "EveAuthManager", MagicMock(return_value=fake_service))
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())

    result = CliRunner().invoke(
        main_typer.app,
        ["--application-directory", str(tmp_path), "credentials", *command, "--quiet"],
    )

    assert result.exception is error
    assert result.stdout == ""
    fake_service.__exit__.assert_called_once()


@pytest.mark.parametrize(
    ("command", "payload", "field"),
    [
        ("credentials", '{"clientSecret":"private-marker"}', "name"),
        (
            "credentials",
            (
                '{"name":"example","description":"","clientId":"id",'
                '"clientSecret":["private-marker"],"callbackUrl":"url"}'
            ),
            "clientSecret",
        ),
        ("credentials", '{"clientSecret":"private-marker"', "JSON"),
        ("authorize", '{"credential_name":"private-marker"}', "character_id"),
        (
            "authorize",
            '{"credential_id":"private-marker","character_id":42}',
            "credential_id",
        ),
        ("authorize", '["private-marker"]', "object"),
        ("authorize", '{"credential_name":"private-marker"', "JSON"),
        (
            "authorize",
            '{"credential_name":"main","character_id":"private-marker"}',
            "character_id",
        ),
    ],
)
@pytest.mark.parametrize("from_file", [False, True])
@pytest.mark.parametrize("quiet", [False, True])
def test_invalid_json_input_is_a_visible_usage_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    command: str,
    payload: str,
    field: str,
    from_file: bool,
    quiet: bool,
) -> None:
    """Invalid input reports useful errors without echoing sensitive values."""
    service = MagicMock()
    module = credentials_add if command == "credentials" else authorize_module
    monkeypatch.setattr(module, "EveAuthManager", service)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = ["--application-directory", str(tmp_path)]
    args.extend(["credentials", "add"] if command == "credentials" else ["authorize"])
    if from_file:
        path = tmp_path / "input.json"
        path.write_text(payload, encoding="utf-8")
        args.extend(["--from", str(path)])
    else:
        args.extend(["--from", "-"])
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args, input=payload)

    assert result.exit_code == 2, result.output
    assert field.lower() in result.stderr.lower()
    assert "private-marker" not in result.stderr
    assert result.stdout == ""
    service.assert_not_called()


@pytest.mark.parametrize("quiet", [False, True])
def test_authorize_missing_character_id_is_a_usage_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, quiet: bool
) -> None:
    """Required combined arguments are validated before opening the service."""
    service = MagicMock()
    monkeypatch.setattr(authorize_module, "EveAuthManager", service)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = [
        "--application-directory",
        str(tmp_path),
        "authorize",
        "--credential-name",
        "main",
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 2, result.output
    assert "character_id" in result.stderr
    assert result.stdout == ""
    service.assert_not_called()


@pytest.mark.parametrize("command", ["credentials", "authorize"])
@pytest.mark.parametrize("quiet", [False, True])
def test_interactive_stdin_is_reported_as_usage_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str, quiet: bool
) -> None:
    """Interactive stdin gives a visible instruction instead of a raw exception."""
    module = credentials_add if command == "credentials" else authorize_module
    service = MagicMock()
    monkeypatch.setattr(module, "EveAuthManager", service)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    real_get_stdin = cli_helpers.get_stdin

    def get_interactive_stdin() -> str:
        with patch.object(sys.stdin, "isatty", return_value=True):
            return real_get_stdin()

    monkeypatch.setattr(cli_helpers, "get_stdin", get_interactive_stdin)
    args = ["--application-directory", str(tmp_path)]
    args.extend(
        ["credentials", "add"]
        if command == "credentials"
        else ["authorize", "--from", "-"]
    )
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 2, result.output
    assert "--from" in result.stderr
    assert "pipe" in result.stderr.lower()
    assert result.stdout == ""
    service.assert_not_called()


@pytest.mark.parametrize("command", ["credentials", "authorize"])
@pytest.mark.parametrize("failure", ["missing", "invalid-utf8"])
@pytest.mark.parametrize("quiet", [False, True])
def test_invalid_input_file_is_reported_before_service(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    command: str,
    failure: str,
    quiet: bool,
) -> None:
    """Missing and undecodable input files produce visible usage errors."""
    module = credentials_add if command == "credentials" else authorize_module
    service = MagicMock()
    monkeypatch.setattr(module, "EveAuthManager", service)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    path = tmp_path / "input.json"
    if failure == "invalid-utf8":
        path.write_bytes(b'{"clientSecret":"private-marker"}\xff')
    args = ["--application-directory", str(tmp_path)]
    args.extend(["credentials", "add"] if command == "credentials" else ["authorize"])
    args.extend(["--from", str(path)])
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 2, result.output
    assert "--from" in result.stderr
    assert ("utf-8" if failure == "invalid-utf8" else "input") in result.stderr.lower()
    assert "private-marker" not in result.stderr
    assert result.stdout == ""
    service.assert_not_called()


@pytest.mark.parametrize("command", ["credentials", "authorize"])
def test_invalid_stdin_encoding_is_reported(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    """Undecodable piped input fails visibly without echoing its contents."""
    module = credentials_add if command == "credentials" else authorize_module
    service = MagicMock()
    monkeypatch.setattr(module, "EveAuthManager", service)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = ["--application-directory", str(tmp_path)]
    args.extend(
        ["credentials", "add"]
        if command == "credentials"
        else ["authorize", "--from", "-"]
    )
    args.append("--quiet")

    result = CliRunner().invoke(
        main_typer.app, args, input=b'{"clientSecret":"private-marker"}\xff'
    )

    assert result.exit_code == 2, result.output
    assert "--from" in result.stderr
    assert "decoded" in result.stderr
    assert "private-marker" not in result.stderr
    assert result.stdout == ""
    service.assert_not_called()


@pytest.mark.parametrize(
    ("command", "module"),
    [
        ("list", characters_list),
        ("refresh", characters_refresh),
        ("revoke", characters_revoke),
    ],
)
def test_embedded_character_commands_without_options_require_selector(
    monkeypatch: pytest.MonkeyPatch, command: str, module: object
) -> None:
    """Embedded commands report missing selectors even with no options."""
    service = MagicMock()
    monkeypatch.setattr(module, "EveAuthManager", service)
    result = CliRunner().invoke(embedded_app, ["characters", command])
    assert result.exit_code == 2, result.output
    assert (
        "Either --credential-id or --credential-name must be provided." in result.stderr
    )
    service.assert_not_called()


@pytest.mark.parametrize("group", ["credentials", "characters"])
@pytest.mark.parametrize("detail", [False, True])
@pytest.mark.parametrize("plain", [False, True])
@pytest.mark.parametrize("quiet", [False, True])
@pytest.mark.parametrize("explicit_stdout", [False, True])
def test_list_results_go_to_stdout_even_when_quiet(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    group: str,
    detail: bool,
    plain: bool,
    quiet: bool,
    explicit_stdout: bool,
) -> None:
    """List reports are results, not suppressible diagnostic messages."""
    monkeypatch.chdir(tmp_path)
    dash_file = tmp_path / "-"
    dash_file.write_text("unchanged", encoding="utf-8")
    credential_id = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    credential = AuthCredential(
        credential_id=credential_id,
        created_at=1,
        name="Example App",
        description="Example",
        clientId="example-id",
        clientSecret="example-secret",
        callbackUrl="https://example.com/callback",
    )
    character = AuthorizedCharacter(
        character_id=42,
        credential_id=credential_id,
        character_name="Example Pilot",
        expires_at=4_600,
        oauth_token=OauthToken(
            token_data={
                "access_token": "example-access",
                "refresh_token": "example-refresh",
                "expires_in": 3_600,
                "token_type": "Bearer",
            }
        ),
    )
    details = credentials_list.CredentialDetails(
        auth_credentials=credential, authorized_character_count=1
    )
    monkeypatch.setattr(
        credentials_list,
        "_get_credentials_details",
        MagicMock(return_value=details if detail else [details]),
    )
    manager = MagicMock(spec=EveAuthManager)
    manager.__enter__.return_value = manager
    manager.get_credential.return_value = credential
    manager.get_character.return_value = character
    manager.list_characters.return_value = [character]
    monkeypatch.setattr(
        characters_list, "EveAuthManager", MagicMock(return_value=manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())

    args = ["--application-directory", str(tmp_path), group, "list"]
    if group == "characters":
        args.extend(["--credential-name", "example"])
        if detail:
            args.extend(["--character-id", "42"])
    elif detail:
        args.extend(["--credential-name", "example"])
    if plain:
        args.append("--plain")
    if quiet:
        args.append("--quiet")
    if explicit_stdout:
        args.extend(["--to", "-"])

    result = CliRunner().invoke(main_typer.app, args)
    assert result.exit_code == 0, result.output
    assert (
        "Example App" if group == "credentials" else "Example Pilot"
    ) in result.stdout
    assert result.stderr == ""
    assert dash_file.read_text(encoding="utf-8") == "unchanged"
    if plain:
        assert result.stdout.startswith("# ")


@pytest.mark.parametrize("group", ["credentials", "characters"])
@pytest.mark.parametrize("quiet", [False, True])
def test_list_existing_destination_is_rejected_before_fetching(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    group: str,
    quiet: bool,
) -> None:
    """Avoid opening the service when a report would overwrite an existing file."""
    output = tmp_path / "report.md"
    output.write_text("unchanged", encoding="utf-8")
    lookup = MagicMock()
    manager = MagicMock()
    monkeypatch.setattr(credentials_list, "_get_credentials_details", lookup)
    monkeypatch.setattr(characters_list, "EveAuthManager", manager)
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = [
        "--application-directory",
        str(tmp_path),
        group,
        "list",
        "--to",
        str(output),
    ]
    if group == "characters":
        args.extend(["--credential-name", "example"])
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 2, result.output
    assert "already exists" in result.stderr
    assert "--overwrite" in result.stderr
    assert result.stdout == ""
    assert output.read_text(encoding="utf-8") == "unchanged"
    lookup.assert_not_called()
    manager.assert_not_called()


@pytest.mark.parametrize("group", ["credentials", "characters"])
def test_list_overwrite_replaces_existing_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, group: str
) -> None:
    """Explicit overwrite permits saving a report over an existing file."""
    output = tmp_path / "report.md"
    output.write_text("old", encoding="utf-8")
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    monkeypatch.setattr(credentials_list, "_get_credentials_details", MagicMock())
    monkeypatch.setattr(
        credentials_list, "detailed_list", MagicMock(return_value="report")
    )
    manager = MagicMock(spec=EveAuthManager)
    manager.__enter__.return_value = manager
    manager.list_characters.return_value = [object()]
    monkeypatch.setattr(
        characters_list, "EveAuthManager", MagicMock(return_value=manager)
    )
    monkeypatch.setattr(
        characters_list,
        "list_characters_summary",
        MagicMock(return_value="report"),
    )
    args = [
        "--application-directory",
        str(tmp_path),
        group,
        "list",
        "--to",
        str(output),
        "--overwrite",
        "--quiet",
    ]
    if group == "characters":
        args.extend(["--credential-name", "example"])

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 0, result.output
    assert output.read_text(encoding="utf-8").strip() == "report"
    assert result.stdout == ""
    assert result.stderr == ""


@pytest.mark.parametrize("command", ["authorize", "lookup"])
def test_json_commands_dash_destination_is_stdout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str
) -> None:
    """Explicit dash remains stdout even when a file named dash exists."""
    monkeypatch.chdir(tmp_path)
    dash_file = tmp_path / "-"
    dash_file.write_text("unchanged", encoding="utf-8")
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    payload: dict[str, object] = {
        "credential_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "character_id": 42,
        "character_name": "Pilot",
        "access_token": "token",
        "expires_at": 4600,
    }
    manager = MagicMock(spec=EveAuthManager)
    manager.__enter__.return_value = manager
    manager.get_authorization_payload.return_value = payload
    monkeypatch.setattr(
        authorize_module, "EveAuthManager", MagicMock(return_value=manager)
    )
    monkeypatch.setattr(lookup_cli, "lookup_names", MagicMock(return_value={}))
    args = ["--application-directory", str(tmp_path)]
    expected: dict[str, object]
    if command == "authorize":
        args.extend(
            ["authorize", "--credential-name", "example", "--character-id", "42"]
        )
        expected = payload
    else:
        args.extend(["util", "name-lookup", "--name", "example"])
        expected = {}
    args.extend(["--to", "-", "--quiet"])

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == expected
    assert result.stderr == ""
    assert dash_file.read_text(encoding="utf-8") == "unchanged"


@pytest.fixture
def character_command_service(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """Provide one mocked service for character CLI commands."""
    manager = MagicMock(spec=EveAuthManager)
    manager.__enter__.return_value = manager
    credential_id = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    manager.get_credential.return_value = SimpleNamespace(credential_id=credential_id)
    character = SimpleNamespace(character_id=42, character_name="Jane")
    manager.get_character.return_value = character
    manager.list_characters.return_value = [character]
    manager.refresh_character.return_value = character
    manager.refresh_characters.return_value = [character]
    manager.authorize_character.return_value = SimpleNamespace(
        already_authorized=True, credential_id=credential_id, character_name="Jane"
    )
    for module in (characters_add, characters_list, characters_refresh):
        monkeypatch.setattr(module, "EveAuthManager", MagicMock(return_value=manager))
    monkeypatch.setattr(
        characters_list, "detailed_list", MagicMock(return_value="detail")
    )
    monkeypatch.setattr(
        characters_list,
        "list_characters_summary",
        MagicMock(return_value="summary"),
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    return manager


@pytest.mark.parametrize(
    ("command", "service_method"),
    [
        ("add", "authorize_character"),
        ("list", "get_character"),
        ("refresh", "refresh_character"),
    ],
)
def test_character_commands_accept_character_id_option(
    tmp_path: Path,
    character_command_service: MagicMock,
    command: str,
    service_method: str,
) -> None:
    """Character options dispatch the selected ID through the real CLI parser."""
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "characters",
            command,
            "--credential-name",
            "main",
            "--character-id",
            "42",
        ],
    )
    assert result.exit_code == 0, result.output
    assert (
        getattr(character_command_service, service_method).call_args.kwargs[
            "character_id"
        ]
        == 42
    )


@pytest.mark.parametrize("command", ["add", "list", "refresh"])
def test_character_commands_reject_legacy_positional_id(
    tmp_path: Path, character_command_service: MagicMock, command: str
) -> None:
    """Old positional character selectors do not perform operations."""
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "characters",
            command,
            "42",
            "--credential-name",
            "main",
        ],
    )
    assert result.exit_code != 0
    character_command_service.__enter__.assert_not_called()


@pytest.mark.parametrize(
    ("command", "service_method"),
    [("list", "list_characters"), ("refresh", "refresh_characters")],
)
def test_character_commands_without_id_still_target_all(
    tmp_path: Path,
    character_command_service: MagicMock,
    command: str,
    service_method: str,
) -> None:
    """Omitting the optional selector keeps summary/all-character behavior."""
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "characters",
            command,
            "--credential-name",
            "main",
        ],
    )
    assert result.exit_code == 0, result.output
    getattr(character_command_service, service_method).assert_called_once()


@pytest.mark.parametrize("command", ["refresh", "revoke"])
@pytest.mark.parametrize("selected", [False, True])
@pytest.mark.parametrize("quiet", [False, True])
def test_character_operation_results_are_visible_on_stdout(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    command: str,
    selected: bool,
    quiet: bool,
) -> None:
    """Character operation results remain visible even in quiet mode."""
    credential_id = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    character = SimpleNamespace(character_id=42, character_name="Jane")
    manager = MagicMock(spec=EveAuthManager)
    manager.__enter__.return_value = manager
    manager.get_credential.return_value = SimpleNamespace(credential_id=credential_id)
    manager.refresh_character.return_value = character
    manager.refresh_characters.return_value = [character]
    manager.list_character_identities.return_value = [character]
    manager.revoke_characters.return_value = [character]
    module = characters_refresh if command == "refresh" else characters_revoke
    monkeypatch.setattr(module, "EveAuthManager", MagicMock(return_value=manager))
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())

    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        command,
        "--credential-name",
        "main",
    ]
    if selected:
        args.extend(["--character-id", "42"])
    if command == "revoke":
        args.append("--force")
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 0, result.output
    assert ("Processed" if command == "refresh" else "Revoked") in result.stdout
    assert "42" in result.stdout
    assert "Jane" in result.stdout
    assert result.stderr == ""


@pytest.mark.parametrize("quiet", [False, True])
@pytest.mark.parametrize("confirmed", [False, True])
def test_revoke_confirmation_goes_to_stderr(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    quiet: bool,
    confirmed: bool,
) -> None:
    """Required revocation confirmation remains visible without polluting stdout."""
    manager = MagicMock(spec=EveAuthManager)
    manager.__enter__.return_value = manager
    manager.get_credential.return_value = SimpleNamespace(
        credential_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    )
    character = SimpleNamespace(character_id=42, character_name="Jane")
    manager.list_character_identities.return_value = [character]
    manager.revoke_characters.return_value = [character]
    monkeypatch.setattr(
        characters_revoke, "EveAuthManager", MagicMock(return_value=manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        "revoke",
        "--credential-name",
        "main",
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(
        main_typer.app, args, input="y\n" if confirmed else "n\n"
    )

    assert "Are you sure" in result.stderr
    assert "Are you sure" not in result.stdout
    if confirmed:
        assert result.exit_code == 0, result.output
        assert result.stdout.startswith("# Revoked characters:")
        assert "Jane" in result.stdout
        manager.revoke_characters.assert_called_once()
    else:
        assert result.exit_code != 0
        assert "Revoked characters" not in result.stdout
        manager.revoke_characters.assert_not_called()


@pytest.mark.parametrize("command", ["refresh", "revoke"])
@pytest.mark.parametrize("quiet", [False, True])
def test_character_operations_without_results_only_report_status(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str, quiet: bool
) -> None:
    """Empty operation results produce only an optional informational notice."""
    manager = MagicMock(spec=EveAuthManager)
    manager.__enter__.return_value = manager
    manager.get_credential.return_value = SimpleNamespace(
        credential_id=UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
    )
    manager.refresh_characters.return_value = []
    manager.list_character_identities.return_value = []
    manager.revoke_characters.return_value = []
    module = characters_refresh if command == "refresh" else characters_revoke
    monkeypatch.setattr(module, "EveAuthManager", MagicMock(return_value=manager))
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        command,
        "--credential-name",
        "main",
    ]
    if command == "revoke":
        args.append("--force")
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    assert ("No characters" in result.stderr) is not quiet


def test_character_add_requires_character_id_option(
    tmp_path: Path, character_command_service: MagicMock
) -> None:
    """Adding a character still requires an explicit ID."""
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "characters",
            "add",
            "--credential-name",
            "main",
        ],
    )
    assert result.exit_code != 0
    assert "--character-id" in result.output
    character_command_service.__enter__.assert_not_called()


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
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)
    runner = CliRunner()

    result = runner.invoke(
        main_typer.app, ["--application-directory", "cli", "version"]
    )

    assert result.exit_code == 0, result.output
    assert str(tmp_path / "cli" / "eve_auth_manager.sqlite") in result.stdout
    assert not (tmp_path / "cli").exists()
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
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)

    result = CliRunner().invoke(main_typer.app, ["version"])

    assert result.exit_code == 0, result.output
    assert str(tmp_path / "env" / "eve_auth_manager.sqlite") in result.stdout
    assert not (tmp_path / "env").exists()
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
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)

    result = CliRunner().invoke(main_typer.app, ["version"])

    assert result.exit_code == 0, result.output
    assert str(tmp_path / "dotenv" / "eve_auth_manager.sqlite") in result.stdout
    assert not (tmp_path / "dotenv").exists()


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
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)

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
    monkeypatch.setattr(main_typer, "setup_logging", lambda **kwargs: None)

    result = CliRunner().invoke(
        main_typer.app, ["--application-directory", str(path), "version"]
    )

    assert result.exit_code != 0
    assert "not a directory" in result.output
