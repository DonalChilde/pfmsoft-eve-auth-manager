"""CLI command for revoking one or more authorized characters."""

import sys
from contextlib import redirect_stdout
from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console

from pfmsoft.eve_auth_manager.cli.helpers import (
    get_auth_manager_settings_from_context,
    report_missing_entities,
    report_revocation_errors,
    require_credential_selector,
)
from pfmsoft.eve_auth_manager.service import create_eve_auth_manager

EveAuthManager = create_eve_auth_manager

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
        bool,
        typer.Option(
            "--quiet", help="Suppress informational messages, not results or errors."
        ),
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

    If a revocation fails, earlier characters may already be revoked and
    removed locally. The failed request may also have revoked a token remotely.
    Inspect remaining state before retrying.

    Notes:
        1. One of --credential-id or --credential-name must be provided.
        2. If both --credential-id and --credential-name are provided, --credential-id takes
           precedence.
        3. If --character-id is omitted, all authorized characters for the
           selected credential are targeted.
        4. Without --force, the command prompts for confirmation before
           revocation.

    Outcome:
        Prints the list of revoked character IDs and names to stdout. Declining
        confirmation exits nonzero without revoking characters. An empty
        revocation result exits successfully, with an informational message on
        stderr unless --quiet is used.
    """
    if quiet:
        messenger = Console(stderr=True, quiet=True)
    else:
        messenger = Console(stderr=True)
    require_credential_selector(
        credential_id=credential_id, credential_name=credential_name
    )
    settings = get_auth_manager_settings_from_context(ctx)
    with (
        report_revocation_errors(
            multiple=character_id is None or len(set(character_id)) > 1
        ),
        report_missing_entities(),
        EveAuthManager(settings) as auth_manager,
    ):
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
            # Typer's input prompt writes its final character to stdout.
            with redirect_stdout(sys.stderr):
                confirmed = typer.confirm("\n".join(prompts), abort=True, err=True)
            if not confirmed:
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
    typer.echo("# Revoked characters:\n")
    for character in revoked:
        typer.echo(f"- {character.character_id} - {character.character_name}")
