"""CLI adapters for explicit SQLite maintenance."""

import sqlite3
from typing import Annotated

import typer

from pfmsoft.eve_auth_manager.cli.helpers import get_auth_manager_settings_from_context
from pfmsoft.eve_auth_manager.sqlite.maintenance import check_database, vacuum_database

app = typer.Typer(no_args_is_help=True)


@app.command(name="check")
def check(
    ctx: typer.Context,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Suppress informational messages.")
    ] = False,
) -> None:
    """Check the existing auth database for SQLite integrity errors."""
    settings = get_auth_manager_settings_from_context(ctx)
    if not quiet:
        typer.echo("Checking auth database integrity...", err=True)
    try:
        messages = check_database(settings.authorization_database_path)
    except sqlite3.Error as exc:
        typer.echo(f"Database check failed: {exc}", err=True)
        raise typer.Exit(1) from exc
    if messages != ["ok"]:
        typer.echo("Database integrity check failed:", err=True)
        for message in messages:
            typer.echo(message, err=True)
        raise typer.Exit(1)
    typer.echo("ok")


@app.command(name="vacuum")
def vacuum(
    ctx: typer.Context,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Suppress informational messages.")
    ] = False,
) -> None:
    """Reclaim unused pages in the existing auth database."""
    settings = get_auth_manager_settings_from_context(ctx)
    try:
        vacuum_database(settings.authorization_database_path)
    except sqlite3.Error as exc:
        typer.echo(f"Database vacuum failed: {exc}", err=True)
        raise typer.Exit(1) from exc
    if not quiet:
        typer.echo("Auth database vacuum completed.", err=True)
