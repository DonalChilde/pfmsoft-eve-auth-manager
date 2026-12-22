"""CLI command for removing stored ESI credentials by credential ID."""

from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console

from pfmsoft.eve_auth_manager.cli.helpers import (
    get_auth_manager_settings_from_context,
    report_missing_entities,
    report_revocation_errors,
)
from pfmsoft.eve_auth_manager.service import create_eve_auth_manager

EveAuthManager = create_eve_auth_manager

app = typer.Typer(no_args_is_help=True)


@app.command(name="remove")
def remove_credential(
    ctx: typer.Context,
    credential_id: Annotated[UUID, typer.Argument(help="Credential ID to remove.")],
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            help="Suppress output messages.",
        ),
    ] = False,
) -> None:
    """Remove one stored credential by ID.

    Revokes associated character authorizations and removes the credential
    without confirmation. A failure can leave some characters already revoked;
    the credential remains if revocation fails.

    Notes:
        1. The command expects a valid credential UUID.
        2. Missing credentials or characters are reported on stderr with a
           nonzero exit.
    """
    if quiet:
        messenger = Console(stderr=True, quiet=True)
    else:
        messenger = Console(stderr=True)
    settings = get_auth_manager_settings_from_context(ctx)
    with (
        report_revocation_errors(multiple=True, removing_credential=True),
        report_missing_entities(),
        EveAuthManager(settings) as auth_manager,
    ):
        removed = auth_manager.remove_credential(credential_id=credential_id)
    messenger.print(
        f"Credential with ID {removed.credential_id} - "
        f"{removed.credential_name} has been removed."
    )
