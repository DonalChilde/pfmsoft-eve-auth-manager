"""Shared fixtures for Eve Auth Manager tests."""

from pathlib import Path

import pytest
import typer
from typer.core import TyperCommand

from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings


@pytest.fixture
def typer_context() -> typer.Context:
    """Create a Typer context for direct command tests."""
    return typer.Context(TyperCommand(name="test"))


@pytest.fixture
def cli_context(tmp_path: Path, typer_context: typer.Context) -> typer.Context:
    """Create a Typer context with settings rooted in the test directory."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    typer_context.obj = {SETTINGS_KEY: settings}
    return typer_context
