"""Commands for utility operations."""

import logging
from dataclasses import asdict

import typer

from pfmsoft.eve_auth_manager import __app_name__, __version__
from pfmsoft.eve_auth_manager.cli.helpers import (
    STANDALONE_CONTEXT_KEY,
    get_auth_manager_settings_from_context,
)
from pfmsoft.eve_auth_manager.cli.util.config import app as config_app
from pfmsoft.eve_auth_manager.cli.util.maintenance import app as maintenance_app
from pfmsoft.eve_auth_manager.cli.util.name_lookup import app as name_lookup_app
from pfmsoft.eve_auth_manager.cli.util.reset import app as reset_app
from pfmsoft.eve_auth_manager.logging_config import setup_logging
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, initialize_app

logger = logging.getLogger(__name__)

app = typer.Typer(no_args_is_help=True, name="util", help="Utility commands.")


@app.callback()
def initialize_standalone_util(ctx: typer.Context) -> None:
    """Initialize standalone utility commands except config-only operations."""
    if ctx.obj is None or not ctx.obj.get(STANDALONE_CONTEXT_KEY):
        return
    if ctx.invoked_subcommand in (None, "config"):
        return
    settings = get_auth_manager_settings_from_context(ctx)
    try:
        settings = initialize_app(settings)
        setup_logging(
            log_dir=settings.logging_directory,
            log_level=settings.log_level,
        )
        ctx.obj[SETTINGS_KEY] = settings
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    logger.info(
        f"Starting {__app_name__} v{__version__} with settings: {asdict(settings)!r}"
    )


app.add_typer(maintenance_app)
app.add_typer(name_lookup_app)
app.add_typer(reset_app)
app.add_typer(config_app, name="config", help="Manage Eve Auth configuration.")
