"""Commands for managing Eve Auth Manager configuration."""

from typing import Annotated

import typer

from pfmsoft.eve_auth_manager.cli.helpers import get_auth_manager_settings_from_context
from pfmsoft.eve_auth_manager.settings import get_config_path, reset_config

app = typer.Typer(no_args_is_help=True, help="Manage Eve Auth configuration.")


@app.command(name="reset")
def reset_configuration(
    ctx: typer.Context,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            "-f",
            help="Skip confirmation and replace the config immediately.",
        ),
    ] = False,
) -> None:
    """Replace config.toml with its default template after optional confirmation.

    An existing config is backed up as a timestamped sibling, even with --force.
    The authorization database and tokens are not changed.
    """
    settings = get_auth_manager_settings_from_context(ctx)
    config_path = get_config_path(settings)
    if not force:
        typer.echo(
            f"Reset Eve Auth configuration at {config_path}; "
            "an existing file will be backed up first.",
            err=True,
        )
        if not typer.confirm("Are you sure you want to proceed?", default=False):
            typer.echo("Aborting config reset.", err=True)
            raise typer.Exit()
    try:
        reset_config(settings)
    except OSError as exc:
        typer.echo(f"Configuration reset failed: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"Reset Eve Auth configuration at {config_path}.", err=True)
