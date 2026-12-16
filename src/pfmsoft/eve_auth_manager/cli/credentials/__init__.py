"""Credential management CLI commands."""

import typer

from pfmsoft.eve_auth_manager.cli.credentials.add import app as add_app
from pfmsoft.eve_auth_manager.cli.credentials.list import app as list_app
from pfmsoft.eve_auth_manager.cli.credentials.remove import app as remove_app

app = typer.Typer(
    no_args_is_help=True,
    name="credentials",
    help="Manage ESI authentication credentials.",
)

app.add_typer(add_app)
app.add_typer(list_app)
app.add_typer(remove_app)
"""Credential management CLI commands."""
