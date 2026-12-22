"""CLI command for refreshing authorized character access tokens."""

from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console

from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
    DecodeTokenError,
    TokenRefreshError,
)
from pfmsoft.eve_auth_manager.cli.helpers import (
    get_auth_manager_settings_from_context,
    report_missing_entities,
    require_credential_selector,
)
from pfmsoft.eve_auth_manager.protocols import CharacterIdentityMismatchError
from pfmsoft.eve_auth_manager.service import create_eve_auth_manager

EveAuthManager = create_eve_auth_manager

app = typer.Typer(no_args_is_help=True)


@app.command(name="refresh")
def refresh(
    ctx: typer.Context,
    credential_id: Annotated[
        UUID | None,
        typer.Option(
            "--credential-id",
            help="Credential ID to use. One of --credential-id or --credential-name is required."
            " Takes precedence over --credential-name.",
        ),
    ] = None,
    credential_name: Annotated[
        str | None,
        typer.Option(
            "--credential-name",
            help="Credential name to use when --credential-id is not provided.",
        ),
    ] = None,
    character_id: Annotated[
        int | None,
        typer.Option(
            "--character-id",
            help="Optional character ID to refresh. If omitted, all authorized"
            " characters for the selected credential are processed.",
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
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            help="Suppress informational messages, not results or errors.",
        ),
    ] = False,
) -> None:
    """Refresh access tokens for one or more authorized characters.

    Bulk refresh may save earlier updates before a later failure. A failed
    refresh may rotate the token remotely without saving its replacement,
    leaving the stored token unusable.

    Notes:
        1. One of --credential-id or --credential-name must be provided.
        2. If both --credential-id and --credential-name are provided, --credential-id takes
           precedence.
        3. If --character-id is omitted, all authorized characters for the
           selected credential are processed.
        4. For values 0 through 1200, refresh is skipped when the remaining
           token lifetime is greater than or equal to --min-seconds.
        5. Use -1 to force a refresh. A concurrently refreshed token may be
           returned without another request.

    Outcome:
        Prints the list of processed characters to stdout, including those whose
        tokens did not need refreshing. If no authorized characters are found,
        the command exits successfully with an informational message on stderr.
    """
    if quiet:
        messenger = Console(stderr=True, quiet=True)
    else:
        messenger = Console(stderr=True)
    require_credential_selector(
        credential_id=credential_id, credential_name=credential_name
    )
    settings = get_auth_manager_settings_from_context(ctx)
    try:
        with (
            report_missing_entities(),
            EveAuthManager(settings) as auth_manager,
        ):
            credentials = auth_manager.get_credential(
                credential_id=credential_id, credential_name=credential_name
            )
            if character_id is not None:
                updated_char = auth_manager.refresh_character(
                    credential_id=credentials.credential_id,
                    character_id=character_id,
                    min_seconds=min_seconds,
                )
                updated = [updated_char]
            else:
                updated = auth_manager.refresh_characters(
                    credential_id=credentials.credential_id, min_seconds=min_seconds
                )
                if not updated:
                    messenger.print(
                        "[yellow]No characters found for the specified credentials.[/yellow]"
                    )
                    raise typer.Exit(0)
            typer.echo("# Processed characters:\n")
            for character in updated:
                typer.echo(f"- {character.character_id}: {character.character_name}")
    except (TokenRefreshError, DecodeTokenError, CharacterIdentityMismatchError) as exc:
        if isinstance(exc, TokenRefreshError):
            typer.echo("Token refresh failed.", err=True)
        else:
            typer.echo("Token validation failed.", err=True)
        if character_id is None:
            typer.echo("Some characters may already have been refreshed.", err=True)
        raise typer.Exit(1) from exc
