"""Shared CLI helpers for resolving settings and reading stdin input."""

import sys
from pathlib import Path
from typing import cast
from uuid import UUID

from pydantic import ValidationError
from typer import BadParameter, Context

from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings


def format_input_validation_error(
    error: ValidationError, *, fields: frozenset[str]
) -> str:
    """Summarize input validation errors without exposing supplied values."""
    messages = {
        "missing": "Field required",
        "string_type": "Expected a string",
        "int_type": "Expected an integer",
        "int_parsing": "Expected an integer",
        "list_type": "Expected a list",
        "uuid_type": "Expected a UUID",
        "uuid_parsing": "Expected a UUID",
        "json_invalid": "Invalid JSON",
        "dict_type": "Expected a JSON object",
        "dataclass_type": "Expected a JSON object",
    }
    details: list[str] = []
    for item in error.errors(
        include_input=False, include_context=False, include_url=False
    ):
        location = item["loc"]
        field = location[0] if location and location[0] in fields else "input"
        message = messages.get(item["type"], "Invalid value")
        details.append(f"{field}: {message}")
    return "; ".join(details)


def validate_output_path(path: Path | None, *, overwrite: bool) -> Path | None:
    """Return a file destination, or None for stdout, rejecting existing files."""
    if path is None or path == Path("-"):
        return None
    if path.exists() and not overwrite:
        raise BadParameter(
            f"Output file already exists: {path}. Use --overwrite to replace it.",
            param_hint="--to",
        )
    return path


def require_credential_selector(
    *, credential_id: UUID | None, credential_name: str | None
) -> None:
    """Require at least one credential selector for a CLI operation."""
    if credential_id is None and credential_name is None:
        raise BadParameter(
            "Either --credential-id or --credential-name must be provided."
        )


def get_auth_manager_settings_from_context(ctx: Context) -> EveAuthManagerSettings:
    """Return EveAuthManagerSettings stored in the Typer context.

    Args:
        ctx: Typer command context whose obj mapping should contain the
            initialized Eve Auth Manager settings.

    Returns:
        EveAuthManagerSettings stored under the SETTINGS_KEY key.

    Raises:
        ValueError: If the context does not contain initialized Eve Auth
            Manager settings.
    """
    if ctx.obj is None or SETTINGS_KEY not in ctx.obj:
        raise ValueError(
            f"Auth Manager settings not found in context under key '{SETTINGS_KEY}'."
        )
    return cast(EveAuthManagerSettings, ctx.obj[SETTINGS_KEY])


def get_stdin() -> str:
    """Read piped or redirected stdin content until EOF.

    Returns:
        Full stdin content as a string.

    Raises:
        ValueError: If stdin is attached to an interactive terminal instead
            of a pipe or redirected input source.
    """
    if sys.stdin.isatty():
        raise ValueError("Error: provide a file path or pipe data via stdin.")
    return sys.stdin.read()
