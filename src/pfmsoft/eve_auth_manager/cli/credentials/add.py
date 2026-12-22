"""CLI command for adding ESI application credentials from JSON input."""

import sqlite3
from pathlib import Path
from typing import Annotated

import msgspec
import typer
from rich.console import Console

from pfmsoft.eve_auth_manager.cli.helpers import (
    format_input_validation_error,
    get_auth_manager_settings_from_context,
    read_input_text,
)
from pfmsoft.eve_auth_manager.models import EsiAppCredential
from pfmsoft.eve_auth_manager.service import create_eve_auth_manager

EveAuthManager = create_eve_auth_manager

app = typer.Typer(no_args_is_help=True)


@app.command(name="add")
def add_credentials(
    ctx: typer.Context,
    credentials_file: Annotated[
        Path,
        typer.Option(
            "--from",
            help="Path to the credentials file. Use '-' to read from stdin.",
            file_okay=True,
            dir_okay=False,
            readable=True,
            allow_dash=True,
        ),
    ] = Path("-"),
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            help="Suppress output messages.",
        ),
    ] = False,
) -> None:
    """Add one ESI application credential from JSON input.

    Reads credential JSON from --from <path> or from stdin when --from - is
    used, validates the payload against the EsiAppCredential schema, and
    stores the credential in the auth database.

        The credential JSON is available from the EVE Developers site when
        creating a new ESI application:
        https://developers.eveonline.com/applications

        The JSON payload must use these exact field names:

        {
            "name": "My ESI App",
            "description": "Human-readable description",
            "clientId": "your_client_id",
            "clientSecret": "your_client_secret",
            "callbackUrl": "http://localhost:8080/callback",
            "scopes": ["scope1", "scope2"]
        }


    Notes:
        1. Input must be a JSON object matching the ESI app credential shape.
           The description field is required but may be empty; scopes may be omitted.
        2. The command fails if a conflicting credential already exists.
        3. On success, a status message includes the credential name and
           generated credential ID unless quiet mode is active.
    """
    if quiet:
        messenger = Console(stderr=True, quiet=True)
    else:
        messenger = Console(stderr=True)
    settings = get_auth_manager_settings_from_context(ctx)
    if credentials_file != Path("-"):
        messenger.print(f"Loading credentials from {credentials_file}...")
    creds_text = read_input_text(credentials_file)
    try:
        credentials = msgspec.json.decode(creds_text, type=EsiAppCredential)
    except msgspec.DecodeError as exc:
        raise typer.BadParameter(
            format_input_validation_error(
                exc,
                fields=frozenset(
                    {
                        "name",
                        "description",
                        "clientId",
                        "clientSecret",
                        "callbackUrl",
                        "scopes",
                    }
                ),
            ),
            param_hint="--from",
        ) from exc
    try:
        with EveAuthManager(settings) as auth_manager:
            added_creds = auth_manager.add_credential(credentials)
    except (sqlite3.Error, OSError) as exc:
        typer.echo("Credential could not be added.", err=True)
        raise typer.Exit(1) from exc
    messenger.print(
        f"Credentials added successfully for {added_creds.credential_name}"
        f" with ID: {added_creds.credential_id}"
    )
