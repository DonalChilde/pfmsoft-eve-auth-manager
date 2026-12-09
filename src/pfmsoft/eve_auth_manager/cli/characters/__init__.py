"""Character authorization and state management commands."""

import typer

from pfmsoft.eve_auth_manager.cli.characters.add import app as add_app
from pfmsoft.eve_auth_manager.cli.characters.example import app as example_app
from pfmsoft.eve_auth_manager.cli.characters.list import app as list_app
from pfmsoft.eve_auth_manager.cli.characters.refresh import app as refresh_app
from pfmsoft.eve_auth_manager.cli.characters.revoke import app as revoke_app

app = typer.Typer(
    no_args_is_help=True,
    name="characters",
    help="Manage authorized character tokens.",
)

app.add_typer(add_app)
app.add_typer(example_app)
app.add_typer(list_app)
app.add_typer(refresh_app)
app.add_typer(revoke_app)
