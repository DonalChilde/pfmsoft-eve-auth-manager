"""CLI command for listing stored authorized characters as markdown."""

from collections.abc import Iterable
from dataclasses import fields
from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer
from mdformat import text as mdformat_text
from rich.console import Console
from rich.markdown import Markdown

from pfmsoft.eve_auth_manager.cli.helpers import (
    get_auth_manager_settings_from_context,
    report_missing_entities,
    require_credential_selector,
    validate_output_path,
)
from pfmsoft.eve_auth_manager.models import AuthorizedCharacter
from pfmsoft.eve_auth_manager.service import create_eve_auth_manager
from pfmsoft.eve_auth_manager.snippets.markdown_tables import MarkdownTable
from pfmsoft.eve_auth_manager.snippets.save_text import save_text_file

EveAuthManager = create_eve_auth_manager

app = typer.Typer(no_args_is_help=True, help="List the currently stored characters.")


def detailed_list(character: AuthorizedCharacter) -> str:
    """Render one character as a formatted markdown details table.

    The output includes all model fields plus a computed expires_in row.
    """
    table = MarkdownTable(headers=["Field", "Value"])
    for field_info in fields(character):
        value = getattr(character, field_info.name)
        table.add_row([field_info.name, value])

    table.add_row(["expires_in", character.expires_in])
    report_string = f"# Character Details\n\n{table.render()}"
    return mdformat_text(report_string, extensions=["tables"])


def list_characters_summary(
    characters: Iterable[AuthorizedCharacter],
) -> str:
    """Render a markdown summary table for multiple characters."""
    table = MarkdownTable(
        headers=["character_id", "character_name", "credential_id", "expires_in"],
    )
    for character in characters:
        table.add_row(
            [
                character.character_id,
                character.character_name,
                character.credential_id,
                character.expires_in,
            ]
        )

    report_string = f"# Characters Summary\n\n{table.render()}"
    return mdformat_text(report_string, extensions=["tables"])


@app.command(name="list")
def list_characters(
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
            help="Optional character ID to list. If omitted, a summary of all"
            " characters for the selected credential is shown.",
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
            help="Print plain markdown text instead of Rich-rendered markdown.",
        ),
    ] = False,
    overwrite: Annotated[
        bool,
        typer.Option(
            "--overwrite",
            help="Overwrite the output file if it already exists.",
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
    """Display authorized characters for the selected credential.

    Detailed reports include access and refresh tokens. Protect the output and
    any saved report files.

    Notes:
        1. One of --credential-id or --credential-name must be provided.
        2. If both --credential-id and --credential-name are provided, --credential-id takes
           precedence.
        3. If --character-id is provided, the command outputs a detailed view for
           that character.
        4. If --character-id is omitted, the command outputs a summary table for
           all characters under the selected credential.
        5. If no characters are found for summary mode, the command exits
           successfully after printing a notice.

    Output:
        Emits markdown either to stdout (default or --to -) or to --to file path. By
        default, stdout output is rendered with Rich markdown. Use --plain to
        emit plain markdown text.
    """
    if quiet:
        messenger = Console(stderr=True, quiet=True)
    else:
        messenger = Console(stderr=True)
    require_credential_selector(
        credential_id=credential_id, credential_name=credential_name
    )
    file_path = validate_output_path(file_path, overwrite=overwrite)
    settings = get_auth_manager_settings_from_context(ctx)
    with (
        report_missing_entities(),
        EveAuthManager(settings) as auth_manager,
    ):
        credentials = auth_manager.get_credential(
            credential_id=credential_id, credential_name=credential_name
        )
        if character_id is not None:
            character = auth_manager.get_character(
                credential_id=credentials.credential_id, character_id=character_id
            )
            output = detailed_list(character)
        else:
            characters = auth_manager.list_characters(
                credential_id=credentials.credential_id
            )
            if not characters:
                messenger.print("[yellow]No characters found in the database.[/yellow]")
                raise typer.Exit(0)
            output = list_characters_summary(characters)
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
            messenger.print(f"Output saved to {output_path}")
