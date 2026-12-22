"""Standalone Typer entry point for Eve Auth Manager.

Initializes application settings and logging when the packaged CLI is run
directly.

Notes:
    This module is only used for the standalone CLI entry point. When the
    commands are embedded in another Typer application, that application is
    responsible for initializing EveAuthManagerSettings and storing them in
    typer.Context.obj under `pfmsoft.eve_auth_manager.settings.SETTINGS_KEY`.
"""

import logging
from dataclasses import asdict
from pathlib import Path
from typing import Annotated

import typer

from pfmsoft.eve_auth_manager import __app_name__, __version__
from pfmsoft.eve_auth_manager.cli.helpers import STANDALONE_CONTEXT_KEY
from pfmsoft.eve_auth_manager.logging_config import setup_logging
from pfmsoft.eve_auth_manager.settings import (
    SETTINGS_KEY,
    get_settings,
    initialize_app,
)

from . import app as auth_manager_app
from .authorize import app as authorize_app
from .version import app as version_app

logger = logging.getLogger(__name__)


def _show_version(value: bool) -> None:
    """Print the installed version and exit before application initialization."""
    if value:
        typer.echo(f"{__app_name__} {__version__}")
        raise typer.Exit()


def default_options(
    ctx: typer.Context,
    application_directory: Annotated[
        Path | None,
        typer.Option(
            "--application-directory",
            help="Application directory for configuration, database, and logs.",
        ),
    ] = None,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_show_version,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Initialize settings and logging for standalone CLI execution.

    Args:
        ctx: Typer command context used to store shared application settings
            for downstream subcommands.
        application_directory: Override the configured application directory.
        version: Whether to print the installed version and exit.

    Notes:
        The resolved EveAuthManagerSettings object is stored in ctx.obj under
        the SETTINGS_KEY key.
    """
    invoked_subcommand = getattr(ctx, "invoked_subcommand", None)
    is_utility_group = invoked_subcommand == "util"
    try:
        settings = get_settings(
            application_directory,
            load_config=not is_utility_group,
        )
        if invoked_subcommand not in (None, "version", "util"):
            settings = initialize_app(settings)
            setup_logging(
                log_dir=settings.logging_directory,
                log_level=settings.log_level,
            )
            logger.info(
                f"Starting {__app_name__} v{__version__} with settings: "
                f"{asdict(settings)!r}"
            )
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    ctx.obj = {
        SETTINGS_KEY: settings,
        STANDALONE_CONTEXT_KEY: True,
    }


app = typer.Typer(
    no_args_is_help=True,
    callback=default_options,
    help="Manage ESI authentication credentials and tokens.",
)

app.add_typer(auth_manager_app, help="EVE Auth Manager CLI")
# These commands are specific to the eve-auth command and are not intended to be used
# when the CLI is embedded in another Typer application.
app.add_typer(authorize_app)
app.add_typer(version_app)
