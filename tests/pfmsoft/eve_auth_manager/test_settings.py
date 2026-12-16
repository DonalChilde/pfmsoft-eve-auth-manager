"""Tests for normalized settings helpers and defaults."""

import tomllib
from pathlib import Path
from typing import BinaryIO, TextIO

import pytest

import pfmsoft.eve_auth_manager.settings as settings_module
from pfmsoft.eve_auth_manager import __app_name__, __url__, __version__
from pfmsoft.eve_auth_manager.settings import EveAuthManagerSettings
from pfmsoft.eve_auth_manager.snippets import toml_config


def test_user_agent_constants_identify_eve_auth_manager() -> None:
    """Eve Auth's identity and standalone User-Agent use package metadata."""
    assert settings_module.EVE_AUTH_IDENTITY == {
        "product_name": __app_name__,
        "version": __version__,
        "contact": __url__,
    }
    assert settings_module.USER_AGENT == (f"{__app_name__}/{__version__} ({__url__})")


def test_pydantic_settings_uses_provided_application_directory() -> None:
    """Pydantic settings should preserve an explicitly provided app directory."""
    settings = settings_module.EveAuthManagerSettingsPydantic(
        application_directory=Path("/tmp/eve-auth"),
        _env_file=None,
    )

    assert settings.application_directory == Path("/tmp/eve-auth")


def test_settings_precedence_keeps_env_and_dev_dotenv_before_defaults(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Environment beats dotenv, and .env.dev beats .env."""
    monkeypatch.chdir(tmp_path)
    env_name = settings_module.ENV_PREFIX + "APPLICATION_DIRECTORY"
    monkeypatch.delenv(env_name, raising=False)
    (tmp_path / ".env").write_text(
        f"{env_name}={tmp_path / 'from-env-file'}\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.dev").write_text(
        f"{env_name}={tmp_path / 'from-dev-file'}\n",
        encoding="utf-8",
    )

    dotenv_settings = settings_module.EveAuthManagerSettingsPydantic()
    assert dotenv_settings.application_directory == tmp_path / "from-dev-file"

    monkeypatch.setenv(env_name, str(tmp_path / "from-environment"))
    env_settings = settings_module.EveAuthManagerSettingsPydantic()
    assert env_settings.application_directory == tmp_path / "from-environment"

    explicit_settings = settings_module.get_settings(tmp_path / "from-explicit")
    assert explicit_settings.application_directory == tmp_path / "from-explicit"


def test_get_settings_builds_normalized_settings_from_default_pydantic(
    monkeypatch, tmp_path: Path
) -> None:
    """get_settings should resolve defaults without filesystem side effects."""

    class FakePydanticSettings:
        def __init__(self) -> None:
            self.application_directory = tmp_path / "eve-auth"

    monkeypatch.setattr(
        settings_module,
        "EveAuthManagerSettingsPydantic",
        FakePydanticSettings,
    )

    result = settings_module.get_settings()

    assert result == EveAuthManagerSettings(
        application_directory=tmp_path / "eve-auth",
        authorization_database_path=tmp_path / "eve-auth/eve_auth_manager.sqlite",
        logging_directory=tmp_path / "eve-auth/logs",
    )
    assert not result.application_directory.exists()


def test_read_config_file_handles_missing_empty_and_malformed_files(
    tmp_path: Path,
) -> None:
    """Absent and valid empty TOML files are empty mappings; malformed TOML fails."""
    path = tmp_path / "config.toml"

    assert settings_module.read_config_file(path) == {}
    path.write_text("# defaults\n", encoding="utf-8")
    assert settings_module.read_config_file(path) == {}
    path.write_text("invalid =", encoding="utf-8")

    with pytest.raises(tomllib.TOMLDecodeError):
        settings_module.read_config_file(path)


def test_get_settings_rejects_unknown_toml_keys_without_creating_files(
    tmp_path: Path,
) -> None:
    """TOML keys not declared by Eve Auth fail, and resolution remains pure."""
    (tmp_path / "config.toml").write_text("unknown = 1\n", encoding="utf-8")

    with pytest.raises(ValueError, match="unknown"):
        settings_module.get_settings(tmp_path)

    assert list(tmp_path.iterdir()) == [tmp_path / "config.toml"]


def test_merge_config_settings_returns_a_new_unchanged_settings_object(
    tmp_path: Path,
) -> None:
    """Empty TOML preserves declared settings while returning a fresh object."""
    settings = settings_module.get_settings(tmp_path, load_config=False)

    merged = settings_module.merge_config_settings(settings, {})

    assert merged == settings
    assert merged is not settings
    assert settings_module.get_config_path(settings) == tmp_path / "config.toml"


def test_initialize_config_creates_default_and_preserves_existing_file(
    tmp_path: Path,
) -> None:
    """Config initialization creates the file and preserves existing TOML."""
    settings = settings_module.get_settings(tmp_path)
    settings_module.initialize_config(settings)
    config_path = settings_module.get_config_path(settings)
    original_content = config_path.read_text(encoding="utf-8")

    assert original_content == "# Eve Auth Manager configuration.\n"
    assert settings_module.get_settings(tmp_path) == settings
    assert not settings.logging_directory.exists()
    assert not settings.authorization_database_path.exists()

    config_path.write_text("# user-owned config\n", encoding="utf-8")
    settings_module.initialize_config(settings)
    assert config_path.read_text(encoding="utf-8") == "# user-owned config\n"


def test_initialize_config_does_not_create_application_directory(
    tmp_path: Path,
) -> None:
    """Config-only initialization requires an existing application directory."""
    application_directory = tmp_path / "not-created"
    settings = settings_module.get_settings(application_directory, load_config=False)

    with pytest.raises(FileNotFoundError):
        settings_module.initialize_config(settings)

    assert not application_directory.exists()


def test_initialize_app_creates_directories_and_config(tmp_path: Path) -> None:
    """App initialization creates required directories before the config."""
    application_directory = tmp_path / "app"
    settings = settings_module.get_settings(application_directory, load_config=False)

    settings_module.initialize_app(settings)

    assert application_directory.is_dir()
    assert settings.logging_directory.is_dir()
    assert settings_module.get_config_path(settings).is_file()


def test_initialize_config_does_not_replace_a_concurrently_created_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Exclusive creation keeps a config created during initialization intact."""
    settings = settings_module.get_settings(tmp_path, load_config=False)
    config_path = settings_module.get_config_path(settings)
    original_open = Path.open

    def create_file_before_exclusive_open(
        path: Path, mode: str = "r", *args: object, **kwargs: object
    ) -> BinaryIO | TextIO:
        if path == config_path and mode == "x":
            with original_open(path, "x", encoding="utf-8") as config_file:
                config_file.write("# concurrent config\n")
            raise FileExistsError(str(path))
        return original_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", create_file_before_exclusive_open)

    settings_module.initialize_config(settings)

    assert config_path.read_text(encoding="utf-8") == "# concurrent config\n"


def test_initialize_config_rejects_malformed_existing_file_without_replacing_it(
    tmp_path: Path,
) -> None:
    """Malformed existing config is reported and left unchanged."""
    settings = settings_module.get_settings(tmp_path, load_config=False)
    config_path = settings_module.get_config_path(settings)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text("invalid = [", encoding="utf-8")

    with pytest.raises(tomllib.TOMLDecodeError):
        settings_module.initialize_config(settings)

    assert config_path.read_text(encoding="utf-8") == "invalid = ["


def test_reset_config_backs_up_malformed_toml_and_changes_no_database(
    tmp_path: Path,
) -> None:
    """Config reset backs up malformed bytes and leaves unrelated DB state alone."""
    settings = settings_module.get_settings(tmp_path, load_config=False)
    config_path = settings_module.get_config_path(settings)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    malformed_content = b"invalid = ["
    config_path.write_bytes(malformed_content)
    database_path = settings.authorization_database_path
    database_path.write_bytes(b"database")

    settings_module.reset_config(settings)

    backups = list(tmp_path.glob("config.*.toml.bak"))
    assert len(backups) == 1
    assert backups[0].read_bytes() == malformed_content
    assert config_path.read_text(encoding="utf-8") == (
        "# Eve Auth Manager configuration.\n"
    )
    assert database_path.read_bytes() == b"database"
    assert not settings.logging_directory.exists()
    assert settings_module.get_settings(tmp_path) == settings


def test_reset_config_creates_defaults_when_config_is_absent(tmp_path: Path) -> None:
    """Reset creates the default config without initializing logs or database."""
    settings = settings_module.get_settings(tmp_path, load_config=False)

    settings_module.reset_config(settings)

    assert settings_module.get_config_path(settings).read_text(encoding="utf-8") == (
        "# Eve Auth Manager configuration.\n"
    )
    assert not settings.logging_directory.exists()
    assert not settings.authorization_database_path.exists()


def test_reset_config_backup_failure_preserves_original(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A failed backup copy never replaces the source config."""
    settings = settings_module.get_settings(tmp_path, load_config=False)
    config_path = settings_module.get_config_path(settings)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text("original config\n", encoding="utf-8")

    def fail_copy(source: object, backup: object) -> None:
        raise OSError("copy failed")

    monkeypatch.setattr(
        toml_config.shutil,
        "copyfileobj",
        fail_copy,
    )

    with pytest.raises(OSError, match="copy failed"):
        settings_module.reset_config(settings)

    assert config_path.read_text(encoding="utf-8") == "original config\n"
    assert not list(tmp_path.glob("config.*.toml.bak"))


def test_reset_config_does_not_overwrite_existing_backup_or_config(
    monkeypatch, tmp_path: Path
) -> None:
    """A timestamp collision fails without touching either existing file."""
    from datetime import UTC, datetime

    fixed_time = datetime(2026, 12, 11, tzinfo=UTC)

    class FixedDateTime:
        @staticmethod
        def now(tz: object) -> datetime:
            return fixed_time

    monkeypatch.setattr(toml_config, "datetime", FixedDateTime)
    settings = settings_module.get_settings(tmp_path, load_config=False)
    config_path = settings_module.get_config_path(settings)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text("keep this\n", encoding="utf-8")
    backup_path = tmp_path / "config.2026-12-11T00-00-00.000000+00-00.toml.bak"
    backup_path.write_text("existing backup\n", encoding="utf-8")

    with pytest.raises(FileExistsError):
        settings_module.reset_config(settings)

    assert config_path.read_text(encoding="utf-8") == "keep this\n"
    assert backup_path.read_text(encoding="utf-8") == "existing backup\n"
