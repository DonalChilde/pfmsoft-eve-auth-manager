"""Shared CLI helpers for settings, input, and output validation."""

import re
import sys
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import cast
from uuid import UUID

import msgspec
from typer import BadParameter, Context, Exit, echo

from pfmsoft.eve_auth_manager.auth.oauth_tokens import TokenRevocationError
from pfmsoft.eve_auth_manager.protocols import (
    CharacterNotFoundError,
    CharactersNotFoundError,
    CredentialNotFoundError,
)
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings

STANDALONE_CONTEXT_KEY = "_eve_auth_manager_standalone"


@contextmanager
def report_missing_entities() -> Generator[None]:
    """Report expected credential and character lookup failures on stderr."""
    try:
        yield
    except (
        CredentialNotFoundError,
        CharacterNotFoundError,
        CharactersNotFoundError,
    ) as exc:
        echo(f"Operation failed: {exc}", err=True)
        raise Exit(1) from exc


@contextmanager
def report_revocation_errors(
    *, multiple: bool, removing_credential: bool = False
) -> Generator[None]:
    """Report revocation failures and possible partial effects."""
    try:
        yield
    except TokenRevocationError as exc:
        echo(
            "Token revocation failed. A token may have been revoked remotely.", err=True
        )
        if multiple:
            echo(
                "Some characters may already have been revoked and removed locally.",
                err=True,
            )
        if removing_credential:
            echo("Credential was not removed.", err=True)
        raise Exit(1) from exc


def format_input_validation_error(
    error: msgspec.DecodeError, *, fields: frozenset[str]
) -> str:
    """Summarize input validation errors without exposing supplied values."""
    error_text = str(error)
    if "JSON is malformed" in error_text or "Input data was truncated" in error_text:
        return "input: Invalid JSON"

    field_match = re.search(r"at `\$\.(\w+)", error_text)
    if field_match is None:
        field_match = re.search(r"field `(\w+)`", error_text)
    field = field_match.group(1) if field_match else "input"
    if field not in fields:
        field = "input"

    if "missing required field" in error_text:
        message = "Field required"
    elif "Expected `str`" in error_text:
        message = "Expected a string"
    elif "Expected `int`" in error_text:
        message = "Expected an integer"
    elif "Expected `array`" in error_text:
        message = "Expected a list"
    elif "Expected `uuid`" in error_text or "Invalid UUID" in error_text:
        message = "Expected a UUID"
    elif "Expected `object`" in error_text:
        message = "Expected a JSON object"
    else:
        message = "Invalid value"
    return f"{field}: {message}"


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
        BadParameter: If stdin is attached to an interactive terminal instead
            of a pipe or redirected input source.
    """
    if sys.stdin.isatty():
        raise BadParameter(
            "Provide a file path or pipe data via stdin.", param_hint="--from"
        )
    return sys.stdin.read()


def read_input_text(path: Path) -> str:
    """Read a UTF-8 file or piped stdin, reporting input failures."""
    try:
        if path == Path("-"):
            return get_stdin()
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise BadParameter(
            "Input could not be decoded; files must use UTF-8.", param_hint="--from"
        ) from exc
    except OSError as exc:
        raise BadParameter(
            f"Cannot read input: {exc.strerror or str(exc)}.", param_hint="--from"
        ) from exc
