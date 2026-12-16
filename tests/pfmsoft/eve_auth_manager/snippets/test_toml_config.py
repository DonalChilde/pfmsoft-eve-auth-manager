# /// script
# requires-python = ">=3.15"
# dependencies = [
#   "pytest>=9.2.0",
#   "pytest-cov>=7.1.0",
#   "ruff>=0.17.6",
# ]
# [tool.uv]
# exclude-newer = "1 week"
# ///
"""Tests for loading TOML configuration and creating timestamped backups."""

import sys
from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo
from pathlib import Path

import pytest

from pfmsoft.eve_auth_manager.snippets import toml_config


@dataclass
class AppConfig:
    """Minimal application configuration used by the loading tests."""

    name: str


def test_load_config_returns_validator_created_object(tmp_path: Path):
    """Load TOML data and return the object created by the validator."""
    config_path = tmp_path / "config.toml"
    config_path.write_text('name = "example"\n', encoding="utf-8")

    config = toml_config.load_config(
        config_path,
        lambda raw: AppConfig(name=raw["name"]),
    )

    assert config == AppConfig(name="example")


def test_load_config_missing_file_raises_file_not_found(tmp_path: Path):
    """Raise FileNotFoundError when the requested TOML file is absent."""
    with pytest.raises(FileNotFoundError):
        toml_config.load_config(
            tmp_path / "missing.toml", lambda raw: AppConfig(raw["name"])
        )


def test_filesystem_safe_iso_timestamp_accepts_timespec(
    monkeypatch: pytest.MonkeyPatch,
):
    """Format a fixed UTC time using the requested ISO timestamp timespec."""

    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return cls(2026, 12, 15, 2, 50, 6, tzinfo=tz or UTC)

    monkeypatch.setattr(toml_config, "datetime", FixedDateTime)

    assert (
        toml_config.filesystem_safe_iso_timestamp("minutes") == "2026-12-15T02-50+00-00"
    )


def test_backup_config_copies_contents_and_uses_safe_timestamp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Copy configuration contents to a timestamped, filesystem-safe backup."""

    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return cls(2026, 12, 15, 2, 50, 6, tzinfo=tz or UTC)

    config_path = tmp_path / "config.toml"
    config_path.write_bytes(b'name = "example"\n')
    monkeypatch.setattr(toml_config, "datetime", FixedDateTime)

    backup_path = toml_config.backup_config(config_path)

    assert backup_path.name == "config.backup-2026-12-15T02-50-06+00-00.toml"
    assert backup_path.read_bytes() == config_path.read_bytes()


def test_backup_config_does_not_overwrite_existing_backup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Reject an existing timestamped backup without modifying it."""

    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return cls(2026, 12, 15, 2, 50, 6, tzinfo=tz or UTC)

    config_path = tmp_path / "config.toml"
    config_path.write_text('name = "new"\n', encoding="utf-8")
    backup_path = tmp_path / "config.backup-2026-12-15T02-50-06+00-00.toml"
    backup_path.write_text("existing backup\n", encoding="utf-8")
    monkeypatch.setattr(toml_config, "datetime", FixedDateTime)

    with pytest.raises(FileExistsError):
        toml_config.backup_config(config_path)

    assert backup_path.read_text(encoding="utf-8") == "existing backup\n"


if __name__ == "__main__":
    # Pass any extra CLI args (e.g., -v, -k) straight to pytest
    sys.exit(pytest.main([__file__, *sys.argv[1:]]))
