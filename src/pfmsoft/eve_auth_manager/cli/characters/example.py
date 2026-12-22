"""CLI command for calling the ESI character attributes example endpoint."""

import json
from typing import Annotated
from uuid import UUID

import typer

from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
    DecodeTokenError,
    TokenRefreshError,
)
from pfmsoft.eve_auth_manager.cli.helpers import (
    get_auth_manager_settings_from_context,
    report_missing_entities,
    require_credential_selector,
)
from pfmsoft.eve_auth_manager.service import (
    CharacterAttributesRequestError,
    create_eve_auth_manager,
)

EveAuthManager = create_eve_auth_manager

app = typer.Typer(no_args_is_help=True)


@app.command(name="example")
def example(
    ctx: typer.Context,
    character_id: Annotated[
        int,
        typer.Option(
            "--character-id",
            help="Character ID whose attributes should be requested.",
        ),
    ],
    credential_id: Annotated[
        UUID | None,
        typer.Option(
            "--credential-id",
            help="Credential ID to use. Takes precedence over --credential-name.",
        ),
    ] = None,
    credential_name: Annotated[
        str | None,
        typer.Option(
            "--credential-name",
            help="Credential name to use when --credential-id is not provided.",
        ),
    ] = None,
    min_seconds: Annotated[
        int,
        typer.Option(
            "--min-seconds",
            help="Refresh below this lifetime; use -1 to force. Valid range: -1 or 0 to 1200.",
            min=-1,
            max=1200,
        ),
    ] = 300,
    indent: Annotated[
        int,
        typer.Option("--indent", help="Number of spaces for JSON indentation."),
    ] = 2,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            help="Suppress informational messages, not results or errors.",
        ),
    ] = False,
) -> None:
    """Fetch an authorized character's ESI character attributes.

    The selected credential must have been authorized with
    `esi-skills.read_skills.v1`, the scope required by ESI for character
    attributes.

    One of --credential-id or --credential-name is required.

    Output:
        Writes the ESI JSON object to stdout. Errors are written to stderr.
    """
    require_credential_selector(
        credential_id=credential_id, credential_name=credential_name
    )
    if character_id <= 0:
        raise typer.BadParameter(
            "Character ID must be a positive integer.",
            param_hint="--character-id",
        )
    settings = get_auth_manager_settings_from_context(ctx)
    try:
        with (
            report_missing_entities(),
            EveAuthManager(settings) as auth_manager,
        ):
            attributes = auth_manager.get_character_attributes(
                credential_id=credential_id,
                credential_name=credential_name,
                character_id=character_id,
                min_seconds=min_seconds,
            )
    except (TokenRefreshError, DecodeTokenError) as exc:
        if isinstance(exc, TokenRefreshError):
            typer.echo("Authorization failed: Token refresh failed.", err=True)
        else:
            typer.echo("Authorization failed: Token validation failed.", err=True)
        raise typer.Exit(1) from exc
    except CharacterAttributesRequestError as exc:
        typer.echo("ESI character attributes request failed.", err=True)
        raise typer.Exit(1) from exc

    typer.echo(json.dumps(attributes, indent=indent))
