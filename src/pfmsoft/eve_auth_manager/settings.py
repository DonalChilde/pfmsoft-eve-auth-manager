"""Configuration models and OAuth-related constants for Eve Auth Manager."""

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from importlib.resources import files
from pathlib import Path
from typing import Any, Literal
from uuid import NAMESPACE_DNS, uuid5

import msgspec
from dotenv import dotenv_values
from typer import get_app_dir

from pfmsoft.eve_auth_manager import __app_name__, __url__, __version__
from pfmsoft.eve_auth_manager.snippets import toml_config
from pfmsoft.eve_auth_manager.snippets.user_agent import (
    HostIdentity,
    build_user_agent,
)

# Typical application settings
APP_DOMAIN = f"{__app_name__}"
APP_NAMESPACE = uuid5(NAMESPACE_DNS, __app_name__)
ENV_PREFIX = __app_name__.replace(".", "_").replace("-", "_").upper() + "_"
SETTINGS_KEY = ENV_PREFIX + "SETTINGS"
APPLICATION_DIRECTORY_ENV = ENV_PREFIX + "APPLICATION_DIRECTORY"
DEFAULT_CONFIG_RESOURCE = "default_config.toml"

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

type LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class EveAuthManagerConfig(
    msgspec.Struct,
    frozen=True,
    kw_only=True,
    forbid_unknown_fields=True,
):
    """User-editable application configuration loaded from `config.toml`."""

    log_level: LogLevel = "INFO"


@dataclass(slots=True, frozen=True, kw_only=True)
class EveAuthManagerSettings:
    """Normalized runtime settings used by the application."""

    application_directory: Path
    authorization_database_path: Path
    logging_directory: Path
    log_level: LogLevel = "INFO"


class EveAuthManagerEnvironmentSettings:
    """Resolve the application directory from the environment and dotenv files.

    Process environment values take precedence over `.env.dev`, `.env`, and the
    platform default.
    """

    def __init__(
        self,
        application_directory: Path | str | None = None,
        **_: object,
    ) -> None:
        """Initialize the compatibility environment settings loader."""
        selected = (
            Path(application_directory)
            if application_directory is not None
            else _get_application_directory()
        )
        self.application_directory = selected


def _get_application_directory() -> Path:
    """Resolve the application directory from the process or dotenv files."""
    environment_value = os.environ.get(APPLICATION_DIRECTORY_ENV)
    if environment_value is not None:
        return Path(environment_value)

    dotenv_configuration: dict[str, str | None] = {}
    for dotenv_path in (Path(".env"), Path(".env.dev")):
        if dotenv_path.is_file():
            dotenv_configuration.update(
                dotenv_values(dotenv_path=dotenv_path, encoding="utf-8")
            )

    dotenv_value = dotenv_configuration.get(APPLICATION_DIRECTORY_ENV)
    if dotenv_value is not None:
        return Path(dotenv_value)
    return Path(get_app_dir(__app_name__))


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
        # This compatibility loader resolves process environment and dotenv files.
        application_directory = (
            EveAuthManagerEnvironmentSettings().application_directory
        )
    application_directory = application_directory.expanduser().resolve()
    if application_directory.exists() and not application_directory.is_dir():
        raise ValueError(
            f"Application directory '{application_directory}' exists but is not a directory."
        )
    if load_config:
        config = _load_application_config(application_directory / "config.toml")
    else:
        _, config = _load_default_config()
    return _resolve_settings(application_directory, config=config)


def _resolve_settings(
    application_directory: Path,
    *,
    config: EveAuthManagerConfig | None = None,
) -> EveAuthManagerSettings:
    """Build normalized runtime settings without filesystem side effects."""
    config = config or EveAuthManagerConfig()
    return EveAuthManagerSettings(
        application_directory=application_directory,
        authorization_database_path=application_directory / "eve_auth_manager.sqlite",
        logging_directory=application_directory / "logs",
        log_level=config.log_level,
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
        return toml_config.load_config(path, lambda raw: raw)
    except FileNotFoundError:
        return {}


def merge_config_settings(
    settings: EveAuthManagerSettings, values: Mapping[str, object]
) -> EveAuthManagerSettings:
    """Return a validated settings copy with TOML values merged."""
    if not values:
        return replace(settings)
    config = _validate_config(dict(values))
    return replace(settings, log_level=config.log_level)


def initialize_config(settings: EveAuthManagerSettings) -> None:
    """Create the default config without creating application directories.

    Existing config files are left untouched and validated. Exclusive file
    creation prevents initialization from replacing a concurrently created
    config file. The application directory must already exist.
    """
    config_path = get_config_path(settings)
    default_content, _ = _load_default_config()
    toml_config.initialize_config(config_path, default_content)
    toml_config.load_config(
        config_path,
        lambda values: merge_config_settings(settings, values),
    )


def initialize_app(
    settings: EveAuthManagerSettings,
) -> EveAuthManagerSettings:
    """Create application resources and return reloaded runtime settings."""
    settings.application_directory.mkdir(parents=True, exist_ok=True)
    initialize_config(settings)
    initialized_settings = get_settings(settings.application_directory)
    initialized_settings.logging_directory.mkdir(parents=True, exist_ok=True)
    return initialized_settings


def reset_config(settings: EveAuthManagerSettings) -> None:
    """Back up and replace only the TOML config with its default template.

    Existing config contents are copied as-is, so malformed TOML can still be
    safely reset. The original is replaced only after the backup and new
    template have both been written successfully.
    """
    config_path = get_config_path(settings)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    default_content, _ = _load_default_config()
    toml_config.reset_config(config_path, default_content)


def _load_application_config(config_path: Path) -> EveAuthManagerConfig:
    """Load existing TOML configuration or the packaged default."""
    if not config_path.exists():
        _, config = _load_default_config()
        return config
    return toml_config.load_config(config_path, _validate_config)


def _load_default_config() -> tuple[str, EveAuthManagerConfig]:
    """Read and validate the packaged default configuration."""
    content = (
        files("pfmsoft.eve_auth_manager")
        .joinpath(DEFAULT_CONFIG_RESOURCE)
        .read_text(encoding="utf-8")
    )
    return content, _validate_config(tomllib.loads(content))


def _validate_config(raw_config: Mapping[str, Any]) -> EveAuthManagerConfig:
    """Validate parsed TOML against the application configuration schema."""
    return msgspec.convert(raw_config, type=EveAuthManagerConfig, strict=True)
