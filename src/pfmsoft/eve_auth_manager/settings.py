"""Configuration models and OAuth-related constants for Eve Auth Manager."""

import os
import shutil
import tempfile
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from uuid import NAMESPACE_DNS, uuid5

from pydantic_settings import BaseSettings, SettingsConfigDict
from typer import get_app_dir

from pfmsoft.eve_auth_manager import __app_name__, __url__, __version__
from pfmsoft.eve_auth_manager.snippets.user_agent import (
    HostIdentity,
    build_user_agent,
)

# Typical application settings
APP_DOMAIN = f"{__app_name__}"
APP_NAMESPACE = uuid5(NAMESPACE_DNS, __app_name__)
ENV_PREFIX = __app_name__.replace(".", "_").replace("-", "_").upper() + "_"
SETTINGS_KEY = ENV_PREFIX + "SETTINGS"

# OAuth-related constants
AUDIENCE = "EVE Online"
"""Expected JWT audience for EVE SSO access tokens."""
OAUTH_METADATA_URL = (
    "https://login.eveonline.com/.well-known/oauth-authorization-server"
)
"""URL to fetch OAuth metadata from the ESI auth server."""
EVE_AUTH_IDENTITY: HostIdentity = {
    "product_name": __app_name__,
    "version": __version__,
    "contact": __url__,
}
"""Identity used for Eve Auth Manager in outbound User-Agent headers."""
USER_AGENT = build_user_agent([EVE_AUTH_IDENTITY])
"""Default User-Agent header value for standalone outbound requests."""
_DEFAULT_CONFIG_CONTENT = "# Eve Auth Manager configuration.\n"


@dataclass(slots=True, kw_only=True)
class EveAuthManagerSettings:
    """Normalized runtime settings used by the application."""

    application_directory: Path
    authorization_database_path: Path
    logging_directory: Path


class EveAuthManagerSettingsPydantic(BaseSettings):
    """Settings for the application loaded from environment variables and optional `.env` files.

    Values are read from environment variables prefixed with the application name,
    altered to uppercase and with non-alphanumeric characters replaced by underscores.
    Values are also read from `.env` or `.env.dev` when present.
    """

    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX,
        env_file=(".env", ".env.dev"),
        env_file_encoding="utf-8",
    )
    application_directory: Path = Path(get_app_dir(__app_name__)).resolve()


def get_settings(
    application_directory: Path | None = None,
    *,
    load_config: bool = True,
) -> EveAuthManagerSettings:
    """Resolve runtime settings without creating application files or directories.

    Args:
        application_directory (Path | None): Optional application directory path.
            If not provided, the default application directory is used.
        load_config: Whether to read and merge the TOML configuration. Disable
            only when recovering or replacing a malformed configuration file.

    Returns:
        Runtime settings dataclass used by the application.

    Raises:
        ValueError: If the provided application directory exists but is not a directory.
        OSError: If the TOML file cannot be read.
        tomllib.TOMLDecodeError: If the TOML file is malformed.
    """
    if application_directory is None:
        # If the application directory is not provided, use the value from the Pydantic
        # settings model. This allows for environment variable overrides and .env file loading.
        application_directory = EveAuthManagerSettingsPydantic().application_directory
    application_directory = application_directory.expanduser().resolve()
    if application_directory.exists() and not application_directory.is_dir():
        raise ValueError(
            f"Application directory '{application_directory}' exists but is not a directory."
        )
    settings = _resolve_settings(application_directory)
    if load_config:
        settings = merge_config_settings(
            settings, read_config_file(get_config_path(settings))
        )
    return settings


def _resolve_settings(application_directory: Path) -> EveAuthManagerSettings:
    """Build normalized runtime settings without filesystem side effects."""
    return EveAuthManagerSettings(
        application_directory=application_directory,
        authorization_database_path=application_directory / "eve_auth_manager.sqlite",
        logging_directory=application_directory / "logs",
    )


def get_config_path(settings: EveAuthManagerSettings) -> Path:
    """Return the TOML configuration path for resolved settings."""
    return settings.application_directory / "config.toml"


def read_config_file(path: Path) -> dict[str, object]:
    """Read TOML configuration, returning an empty mapping when absent.

    Malformed files raise ``tomllib.TOMLDecodeError`` and inaccessible files
    raise their underlying ``OSError``.
    """
    try:
        with path.open("rb") as config_file:
            return tomllib.load(config_file)
    except FileNotFoundError:
        return {}


def merge_config_settings(
    settings: EveAuthManagerSettings, values: Mapping[str, object]
) -> EveAuthManagerSettings:
    """Return a validated settings copy with declared TOML values merged.

    Eve Auth currently declares no TOML-configurable settings. Unknown keys
    fail explicitly rather than being silently accepted.
    """
    if values:
        unknown_keys = ", ".join(sorted(values))
        raise ValueError(f"Unknown TOML configuration key(s): {unknown_keys}.")
    return replace(settings)


def initialize_config(settings: EveAuthManagerSettings) -> None:
    """Create the default config without creating application directories.

    Existing config files are left untouched and validated. Exclusive file
    creation prevents initialization from replacing a concurrently created
    config file. The application directory must already exist.
    """
    config_path = get_config_path(settings)
    merge_config_settings(settings, read_config_file(config_path))
    try:
        with config_path.open("x", encoding="utf-8") as config_file:
            config_file.write(_DEFAULT_CONFIG_CONTENT)
    except FileExistsError:
        merge_config_settings(settings, read_config_file(config_path))


def initialize_app(settings: EveAuthManagerSettings) -> None:
    """Create application directories and initialize the default config."""
    settings.application_directory.mkdir(parents=True, exist_ok=True)
    settings.logging_directory.mkdir(parents=True, exist_ok=True)
    initialize_config(settings)


def reset_config(settings: EveAuthManagerSettings) -> None:
    """Back up and replace only the TOML config with its default template.

    Existing config contents are copied as-is, so malformed TOML can still be
    safely reset. The original is replaced only after the backup and new
    template have both been written successfully.
    """
    config_path = get_config_path(settings)
    config_path.parent.mkdir(parents=True, exist_ok=True)

    if not config_path.exists():
        try:
            with config_path.open("x", encoding="utf-8") as config_file:
                config_file.write(_DEFAULT_CONFIG_CONTENT)
        except FileExistsError:
            raise FileExistsError(
                f"Configuration file appeared during reset and was not replaced: "
                f"{config_path}"
            ) from None
        return

    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    backup_path = config_path.with_name(
        f"{config_path.stem}.{timestamp}{config_path.suffix}.bak"
    )
    backup_created = False
    try:
        with config_path.open("rb") as source:
            with backup_path.open("xb") as backup:
                backup_created = True
                shutil.copyfileobj(source, backup)
    except OSError:
        if backup_created:
            backup_path.unlink()
        raise

    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=config_path.parent,
            prefix=f".{config_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            temporary_file.write(_DEFAULT_CONFIG_CONTENT)
        os.replace(temporary_path, config_path)
    except OSError:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
        raise
