"""Commands for utility operations."""

import typer

from pfmsoft.eve_auth_manager.cli.util.maintenance import app as maintenance_app
from pfmsoft.eve_auth_manager.cli.util.name_lookup import app as name_lookup_app
from pfmsoft.eve_auth_manager.cli.util.reset import app as reset_app

app = typer.Typer(no_args_is_help=True, name="util", help="Utility commands.")
app.add_typer(maintenance_app)
app.add_typer(name_lookup_app)
app.add_typer(reset_app)
