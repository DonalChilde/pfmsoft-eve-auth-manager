"""CLI command for revoking one or more authorized characters."""

from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console

from pfmsoft.eve_auth_manager.cli.helpers import get_auth_manager_settings_from_context
from pfmsoft.eve_auth_manager.service import EveAuthManager

app = typer.Typer(no_args_is_help=True)


@app.command(name="revoke")
def revoke(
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
        list[int] | None,
        typer.Option(
            "--character-id",
            help="Authorized character ID to revoke. Repeat for multiple IDs. If omitted,"
            " all authorized characters for the selected credential are revoked.",
        ),
    ] = None,
    quiet: Annotated[
        bool, typer.Option("--quiet", help="Suppress output messages.")
    ] = False,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            help="Skip confirmation prompt before revocation.",
        ),
    ] = False,
) -> None:
    """Revoke one or more authorized characters for a credential.

    Notes:
        1. One of --credential-id or --credential-name must be provided.
        2. If both --credential-id and --credential-name are provided, --credential-id takes
           precedence.
        3. If --character-id is omitted, all authorized characters for the
           selected credential are targeted.
        4. Without --force, the command prompts for confirmation before
           revocation.

    Outcome:
        Prints the list of revoked character IDs and names. If nothing is
        revoked, the command exits successfully with a warning message.
    """
    if quiet:
        messenger = Console(stderr=True, quiet=True)
    else:
        messenger = Console(stderr=True)
    if credential_id is None and credential_name is None:
        typer.echo(
            "Either --credential-id or --credential-name must be provided.", err=True
        )
        raise typer.Exit(1)
    settings = get_auth_manager_settings_from_context(ctx)
    with EveAuthManager(settings.authorization_database_path) as auth_manager:
        credentials = auth_manager.get_credential(
            credential_id=credential_id, credential_name=credential_name
        )
        identities = auth_manager.list_character_identities(
            credential_id=credentials.credential_id
        )
        ids_with_names = {item.character_id: item.character_name for item in identities}
        revocation_set = set(character_id) if character_id is not None else None
        for char_id in revocation_set or []:
            if char_id not in ids_with_names:
                typer.echo(
                    f"Character ID {char_id} is not authorized with credentials ID "
                    f"{credentials.credential_id}.",
                    err=True,
                )
                raise typer.Exit(1)
        if not force:
            prompts: list[str] = []
            if revocation_set is None:
                prompts.append(
                    "Are you sure you want to revoke all characters? This action cannot be "
                    "undone."
                )
                for char_id, char_name in ids_with_names.items():
                    prompts.append(f"- {char_id} - {char_name}")
            else:
                prompts.append(
                    "Are you sure you want to revoke the following characters? This action "
                    "cannot be undone."
                )
                for char_id in revocation_set:
                    char_name = ids_with_names[char_id]
                    prompts.append(f"- {char_id} - {char_name}")
            if not typer.confirm("\n".join(prompts), abort=True):
                messenger.print("[yellow]Revocation cancelled.[/yellow]")
                raise typer.Exit(0)
        revoked = auth_manager.revoke_characters(
            credential_id=credentials.credential_id, character_ids=revocation_set
        )
    if not revoked:
        messenger.print(
            "[yellow]No characters were revoked. They may have already been revoked.[/yellow]"
        )
        raise typer.Exit(0)
    messenger.print("# Revoked characters:\n")
    for character in revoked:
        messenger.print(f"- {character.character_id} - {character.character_name}")
