"""CLI command for displaying stored credentials in summary or detailed form."""

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

import typer
from mdformat import text as mdformat_text  # type: ignore
from pfmsoft.eve_snippets import save_text_file
from pfmsoft.eve_snippets.markdown.markdown_table import MarkdownTable
from rich.console import Console
from rich.markdown import Markdown
from whenever import Instant

from pfmsoft.eve_auth_manager.cli.helpers import (
    get_auth_manager_settings_from_context,
    report_missing_entities,
    validate_output_path,
)
from pfmsoft.eve_auth_manager.models import AuthCredential
from pfmsoft.eve_auth_manager.service import EveAuthManager

app = typer.Typer(
    no_args_is_help=True, help="Display the currently stored credentials."
)


@dataclass(slots=True, kw_only=True)
class CredentialDetails:
    """Class to hold detailed information about a credential."""

    auth_credentials: AuthCredential
    authorized_character_count: int


def detailed_display(credential_details: CredentialDetails) -> str:
    """Return a markdown report for one credential with full field details."""
    table = MarkdownTable(headers=["Field", "Value"])
    credentials = credential_details.auth_credentials

    table_rows: list[list[Any]] = []
    table_rows.append(["credential_id", str(credentials.credential_id)])
    table_rows.append(["created_at", Instant.from_timestamp(credentials.created_at)])
    table_rows.append(["characters", credential_details.authorized_character_count])
    table_rows.append(["name", credentials.name])
    table_rows.append(["description", credentials.description])
    table_rows.append(["clientId", credentials.clientId])
    table_rows.append(["clientSecret", credentials.clientSecret])
    table_rows.append(["callbackUrl", credentials.callbackUrl])
    table_rows.append(["scopes", credentials.scopes])
    for row in table_rows:
        table.add_row(row)

    report_string = "\n".join(["# Credential Details", "", table.render()])
    return mdformat_text(report_string, extensions=["tables"])


def display_credentials_summary(
    credential_details: Iterable[CredentialDetails],
) -> str:
    """Return a markdown summary table for multiple stored credentials."""
    table = MarkdownTable(
        headers=["credential_id", "name", "description", "authorized_character_count"]
    )
    for details in credential_details:
        credentials = details.auth_credentials
        table.add_row(
            [
                credentials.credential_id,
                credentials.name,
                credentials.description,
                details.authorized_character_count,
            ]
        )

    report_string = "\n".join(["# Credentials Summary", "", table.render()])
    return mdformat_text(report_string, extensions=["tables"])


@app.command(name="list")
def display(
    ctx: typer.Context,
    credential_id: Annotated[
        UUID | None,
        typer.Option(
            "--credential-id",
            help="ID of the credentials to display. If provided, display detailed "
            "information for the specified credentials. If neither --credential-id nor --credential-name "
            "is provided, a summary of all credentials will be displayed.",
        ),
    ] = None,
    credential_name: Annotated[
        str | None,
        typer.Option(
            "--credential-name",
            help="Name of the credentials to display. If provided, display detailed "
            "information for the specified credentials. If neither --credential-id nor --credential-name "
            "is provided, a summary of all credentials will be displayed.",
        ),
    ] = None,
    file_path: Annotated[
        Path | None,
        typer.Option(
            "--to",
            help="Output path for markdown results. Omit or use '-' for stdout.",
            allow_dash=True,
        ),
    ] = None,
    plain: Annotated[
        bool,
        typer.Option(
            "--plain",
            help="Display the output in plain text markdown instead of Rich markdown.",
        ),
    ] = False,
    overwrite: Annotated[
        bool,
        typer.Option(
            "--overwrite",
            help="Whether to overwrite the output file if it already exists.",
        ),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            help="Suppress informational messages, not results or errors.",
        ),
    ] = False,
) -> None:
    """Display stored credentials as markdown output.

    Shows either:
    1. A detailed report for a selected credential (--credential-id or --credential-name), or
    2. A summary table for all credentials when no selector is provided.

    Notes:
        1. If both --credential-id and --credential-name are provided, --credential-id takes
           precedence.
        2. Use --plain to emit plain markdown text instead of Rich-rendered
           markdown.
        3. Use --to <path> to write output to a file; omit it or use --to -
           for stdout.
        4. If no credentials exist, the command exits successfully after
           showing a notice.
    """
    if quiet:
        messenger = Console(stderr=True, quiet=True)
    else:
        messenger = Console(stderr=True)
    file_path = validate_output_path(file_path, overwrite=overwrite)
    settings = get_auth_manager_settings_from_context(ctx)
    with report_missing_entities():
        credentials = _get_credentials_details(
            settings.authorization_database_path, credential_id, credential_name
        )
    if isinstance(credentials, list):
        if not credentials:
            messenger.print("[yellow]No credentials found in the database.[/yellow]")
            raise typer.Exit(0)
        output = display_credentials_summary(credentials)
    else:
        output = detailed_display(credentials)
    if file_path is None:
        if plain:
            print(output)
        else:
            Console().print(Markdown(output))
    else:
        output_path = save_text_file(
            text=output,
            directory=file_path.parent,
            filename=file_path.name,
            overwrite=overwrite,
        )
        messenger.print(f"Output written to {output_path}")


def _get_credentials_details(
    db_path: Path, credential_id: UUID | None, credential_name: str | None
) -> CredentialDetails | list[CredentialDetails]:
    """Fetch credential display details for one credential or all credentials.

    If credential_id is provided, it is used for lookup. Otherwise credential_name is used
    when provided. If neither selector is provided, details for all credentials
    are returned.
    """
    with EveAuthManager(db_path) as auth_manager:
        if credential_id is not None or credential_name is not None:
            credential = auth_manager.get_credential(
                credential_id=credential_id, credential_name=credential_name
            )
            return CredentialDetails(
                auth_credentials=credential,
                authorized_character_count=auth_manager.count_authorized_characters(
                    credential_id=credential.credential_id
                ),
            )
        else:
            return [
                CredentialDetails(
                    auth_credentials=cred,
                    authorized_character_count=auth_manager.count_authorized_characters(
                        credential_id=cred.credential_id
                    ),
                )
                for cred in auth_manager.list_credentials()
            ]
