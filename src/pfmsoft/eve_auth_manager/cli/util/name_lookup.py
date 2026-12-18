"""Command to search EVE Online entity IDs by name."""

import json
from pathlib import Path
from typing import Annotated

import typer
from httpx2 import HTTPError
from pydantic import ValidationError
from rich.console import Console

from pfmsoft.eve_auth_manager.cli.helpers import validate_output_path
from pfmsoft.eve_auth_manager.name_lookup import lookup_names
from pfmsoft.eve_auth_manager.snippets.save_text import save_text_file

app = typer.Typer(no_args_is_help=True, help="Search EVE Online entity IDs by name.")


@app.command(name="name-lookup")
def name_lookup(
    search_strings: Annotated[
        list[str],
        typer.Option(
            "--name",
            help="Exact entity name to search. Repeat for multiple names.",
        ),
    ],
    file_path: Annotated[
        Path,
        typer.Option(
            "--to",
            help="Output path for JSON results. Use '-' to write to stdout.",
            dir_okay=False,
            writable=True,
            allow_dash=True,
        ),
    ] = Path("-"),
    indent: Annotated[
        int | None,
        typer.Option(
            "--indent",
            help="Number of spaces to use for indentation in the JSON output.",
        ),
    ] = None,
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
            help="Suppress output messages.",
        ),
    ] = False,
) -> None:
    """Search EVE Online entity IDs by exact names.

    Queries the ESI universe IDs endpoint and returns JSON grouped by entity
    type.

    Example:
        uv run eve-auth util name-lookup --name Tritanium

    Output shape:
        {
            "inventory_types": [{"id": 34, "name": "Tritanium"}]
        }

    Notes:
        1. Matching is exact but case-insensitive, as defined by ESI.
        2. Result keys vary based on matching entity types.
    """
    output_destination = validate_output_path(file_path, overwrite=overwrite)
    if quiet:
        messenger = Console(stderr=True, quiet=True)
    else:
        messenger = Console(stderr=True)
    messenger.print(f"Searching for the following names: {', '.join(search_strings)}")
    try:
        search_results = lookup_names(search_strings)
    except HTTPError as exc:
        typer.echo(f"ESI name lookup failed: {exc}", err=True)
        raise typer.Exit(1) from exc
    except json.JSONDecodeError as exc:
        typer.echo("ESI name lookup failed: invalid JSON response.", err=True)
        raise typer.Exit(1) from exc
    except ValidationError as exc:
        typer.echo("ESI name lookup failed: invalid response format.", err=True)
        raise typer.Exit(1) from exc
    if not search_results:
        messenger.print("[yellow]No results found.[/yellow]")
    if output_destination is None:
        print(json.dumps(search_results, indent=indent))
    else:
        output_path = save_text_file(
            text=json.dumps(search_results, indent=indent),
            directory=output_destination.parent,
            filename=output_destination.name,
            overwrite=overwrite,
        )
        messenger.print(f"Output written to {output_path}")
