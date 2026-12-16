# /// script
# requires-python = ">=3.15"
# [tool.uv]
# exclude-newer = "1 week"
# ///
"""Load and validate TOML configuration files, with dated backups.

Version: 1.0.0
Source Url: https://gist.github.com/768678221a4deeccd6ad0a45a726b0c6
Release Date: 2026-12-15

This snippet offers a standard interface for loading and validating TOML config files.
An app using this snippet can pass in a config file path and validation function and
receive a created and validated config object. Backups use the name
`config.backup-<filesystem-safe-iso-timestamp>.toml`.

"""

import shutil
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal


def filesystem_safe_iso_timestamp(
    timespec: Literal[
        "auto", "hours", "minutes", "seconds", "milliseconds", "microseconds"
    ] = "seconds",
) -> str:
    """Format the current UTC time as a filesystem-safe ISO 8601 timestamp.

    Args:
        timespec: Precision of the timestamp, as accepted by ``datetime.isoformat``.

    Returns:
        A UTC ISO 8601 timestamp with colons replaced by hyphens.

    Raises:
        ValueError: If ``timespec`` is not supported by ``datetime.isoformat``.
    """
    return datetime.now(UTC).isoformat(timespec=timespec).replace(":", "-")


def load_config[ConfigT](
    path: str | Path,
    validator: Callable[[dict[str, Any]], ConfigT],
) -> ConfigT:
    """Load TOML and return the validated config object.

    Args:
        path: Path to the TOML configuration file.
        validator: Callable that validates the parsed data and creates a config
            object.

    Returns:
        The config object returned by ``validator``.

    Raises:
        OSError: If the file cannot be opened or read.
        tomllib.TOMLDecodeError: If the file does not contain valid TOML.
    """
    with Path(path).open("rb") as config_file:
        raw_config = tomllib.load(config_file)
    return validator(raw_config)


def backup_config(path: str | Path) -> Path:
    """Create a timestamped sibling backup without overwriting an existing file.

    Args:
        path: Path to the configuration file to back up.

    Returns:
        Path to the created backup file.

    Raises:
        FileNotFoundError: If the configuration file does not exist.
        FileExistsError: If the timestamped backup path already exists.
        OSError: If the file or its metadata cannot be copied.
    """
    config_path = Path(path)
    timestamp = filesystem_safe_iso_timestamp()
    backup_path = config_path.with_name(
        f"{config_path.stem}.backup-{timestamp}{config_path.suffix}"
    )

    with config_path.open("rb") as source, backup_path.open("xb") as destination:
        shutil.copyfileobj(source, destination)
    shutil.copystat(config_path, backup_path)

    return backup_path
