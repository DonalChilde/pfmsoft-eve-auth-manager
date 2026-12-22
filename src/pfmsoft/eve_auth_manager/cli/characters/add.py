"""CLI command for authorizing and adding a character token."""

import webbrowser
from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console

from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
    DecodeTokenError,
    NewTokenRequestError,
)
from pfmsoft.eve_auth_manager.auth.request_authentication_code import (
    start_web_server_and_listen_for_code,
)
from pfmsoft.eve_auth_manager.cli.helpers import (
    get_auth_manager_settings_from_context,
    require_credential_selector,
)
from pfmsoft.eve_auth_manager.protocols import CredentialNotFoundError
from pfmsoft.eve_auth_manager.service import (
    AuthorizationCallbackError,
    AuthorizationCodeNotReceivedError,
    CharacterIdentityMismatchError,
    create_eve_auth_manager,
)

EveAuthManager = create_eve_auth_manager

app = typer.Typer(no_args_is_help=True, help="Authorize and add a character.")


@app.command(name="add")
def add(
    ctx: typer.Context,
    character_id: Annotated[
        int,
        typer.Option(
            "--character-id",
            help="Character ID expected from the authorization flow.",
        ),
    ],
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
    browser_auto_open: Annotated[
        bool,
        typer.Option(
            help="Automatically open the authorization URL in your default browser.",
        ),
    ] = True,
    server_timeout: Annotated[
        int,
        typer.Option(
            "--timeout",
            help="Seconds to wait for the authentication code before the command fails.",
        ),
    ] = 120,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            help="Suppress output messages.",
        ),
    ] = False,
) -> None:
    """Authorize and add one character for the selected credential.

    The local listener binds the host and port from the registered callback URL
    and serves plain HTTP with no TLS. The callback address must be available
    locally and reachable by the browser.

    A failure after token issuance may leave an authorization active remotely
    without a local record.

    Notes:
        1. One of --credential-id or --credential-name must be provided.
        2. If both --credential-id and --credential-name are provided, --credential-id takes
           precedence.
        3. Use --no-browser-auto-open to print the authorization URL instead
           of opening a browser. The URL is also printed if opening fails.
        4. If no authentication code is received before --timeout, the command
           exits with an error.
        5. The returned token is validated and must match --character-id.
        6. If the character is already authorized for the selected credential,
           the command exits successfully without changes.

    Outcome:
        On success, stores the authorized character token and prints the
        character ID, character name, and credential ID.
    """
    messenger = Console(stderr=True, quiet=quiet)
    errors = Console(stderr=True)
    require_credential_selector(
        credential_id=credential_id, credential_name=credential_name
    )

    def get_authorization_code(url: str, callback_url: str, state: str) -> str:
        if browser_auto_open:
            opened = webbrowser.open(url)
            if opened:
                messenger.print("Opened browser for authorization.")
            else:
                errors.print(
                    "Could not automatically open browser. Visit this URL to continue:"
                )
                errors.print(url)
        else:
            errors.print("Visit this URL to continue:")
            errors.print(url)
        try:
            authorization_code = start_web_server_and_listen_for_code(
                redirect_url=callback_url,
                expected_state=state,
                timeout_seconds=server_timeout,
            )
        except TimeoutError as exc:
            raise AuthorizationCallbackError("OAuth callback timed out.") from exc
        except (ValueError, RuntimeError, OSError) as exc:
            raise AuthorizationCallbackError("OAuth callback failed.") from exc
        if authorization_code:
            messenger.print("Received authentication code, exchanging for token...")
        return authorization_code

    settings = get_auth_manager_settings_from_context(ctx)
    try:
        with EveAuthManager(settings) as service:
            result = service.authorize_character(
                character_id=character_id,
                credential_id=credential_id,
                credential_name=credential_name,
                get_authorization_code=get_authorization_code,
            )
    except CredentialNotFoundError as exc:
        typer.echo(f"Authorization failed: {exc}", err=True)
        raise typer.Exit(1) from exc
    except NewTokenRequestError as exc:
        typer.echo("Token request failed.", err=True)
        raise typer.Exit(1) from exc
    except DecodeTokenError as exc:
        typer.echo("Token validation failed.", err=True)
        raise typer.Exit(1) from exc
    except (
        AuthorizationCodeNotReceivedError,
        AuthorizationCallbackError,
        CharacterIdentityMismatchError,
    ) as exc:
        errors.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc

    if result.already_authorized:
        messenger.print(
            f"[yellow]Character ID {character_id} is already authorized with "
            f"credentials ID {result.credential_id}.[/yellow]"
        )
    else:
        messenger.print(
            f"[green]Successfully added {character_id} - {result.character_name} "
            f"with credentials ID {result.credential_id}.[/green]"
        )
