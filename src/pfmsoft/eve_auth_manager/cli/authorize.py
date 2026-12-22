"""CLI command for refreshing an authorized character and emitting an AuthorizedDict."""

from pathlib import Path
from typing import Annotated, NotRequired, TypedDict
from uuid import UUID

import msgspec
import typer
from rich.console import Console

from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
    DecodeTokenError,
    TokenRefreshError,
)
from pfmsoft.eve_auth_manager.cli.helpers import (
    format_input_validation_error,
    get_auth_manager_settings_from_context,
    read_input_text,
    require_credential_selector,
    validate_output_path,
)
from pfmsoft.eve_auth_manager.min_seconds import MinSeconds
from pfmsoft.eve_auth_manager.models import AuthorizedDict
from pfmsoft.eve_auth_manager.protocols import (
    CharacterIdentityMismatchError,
    CharacterNotFoundError,
    CredentialNotFoundError,
)
from pfmsoft.eve_auth_manager.service import create_eve_auth_manager

EveAuthManager = create_eve_auth_manager
from pfmsoft.eve_auth_manager.snippets.save_text import save_text_file

app = typer.Typer(no_args_is_help=True)


class _Arguments(TypedDict):
    credential_id: NotRequired[UUID]
    credential_name: NotRequired[str]
    character_id: int
    min_seconds: MinSeconds


_ARGUMENT_FIELDS = frozenset(
    {"credential_id", "credential_name", "character_id", "min_seconds"}
)


@app.command(name="authorize")
def authorize(
    ctx: typer.Context,
    json_args: Annotated[
        Path | None,
        typer.Option(
            "--from",
            help="Path to a JSON object with authorize arguments. Use '-' to read JSON from stdin.",
            dir_okay=False,
            readable=True,
            allow_dash=True,
        ),
    ] = None,
    file_out: Annotated[
        Path,
        typer.Option(
            "--to",
            help="Output path for AuthorizedDict JSON. Use '-' to write to stdout.",
            dir_okay=False,
            writable=True,
            allow_dash=True,
        ),
    ] = Path("-"),
    credential_id: Annotated[
        UUID | None,
        typer.Option(
            "--credential-id",
            help="Credential ID to use. A credential selector is required via CLI "
            "options or --from JSON. ID takes precedence over name.",
        ),
    ] = None,
    credential_name: Annotated[
        str | None,
        typer.Option(
            "--credential-name",
            help="Credential name to use when no credential ID is supplied by CLI or JSON.",
        ),
    ] = None,
    character_id: Annotated[
        int | None,
        typer.Option("--character-id", help="ID of the character to authorize"),
    ] = None,
    min_seconds: Annotated[
        int | None,
        typer.Option(
            "--min-seconds",
            help="Refresh when the remaining token lifetime is below this many seconds. "
            "Use -1 to force a refresh; otherwise use 0 through 1200. "
            "Defaults to 300 when not provided in JSON.",
            min=-1,
            max=1200,
        ),
    ] = None,
    indent: Annotated[
        int | None,
        typer.Option(
            "--indent",
            help="Number of spaces to use for indentation in the output JSON. Defaults to None.",
        ),
    ] = None,
    overwrite: Annotated[
        bool,
        typer.Option(
            "--overwrite",
            help="Overwrite the existing AuthorizedDict file if it exists.",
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
    """Refresh an authorized character and output an AuthorizedDict JSON payload.

    Combines arguments from CLI options and an optional JSON input source,
    refreshes the selected character if needed, and emits the
    authorization payload.

    Input:
        Arguments may be provided by CLI options and optionally by --from JSON.
        The --from JSON object supports these fields:

        credential_id: Credential UUID to use for authorization.
        credential_name: Credential name to use when credential_id is not provided.
        character_id: Character ID to authorize.
        min_seconds: Minimum remaining token lifetime, or -1 to force refresh.

    Notes:
        1. A credential selector is required via CLI options or --from JSON:
           credential ID or credential name.
           A character ID is required via CLI or --from JSON.
        2. CLI options override their corresponding JSON fields.
        3. Validation is performed after combining the JSON and CLI argument
           sources.
        4. A credential ID takes precedence over a name, even if the ID comes
           from JSON and the name comes from a CLI option.
        5. For values 0 through 1200, refresh when the remaining token lifetime is below
           --min-seconds. A concurrently refreshed token may be returned without
           another request, including with -1.

    Output:
        Emits an AuthorizedDict JSON object. The payload is written to stdout
        when --to - is used, otherwise it is written to the requested file.
        The access token is sensitive. Protect the output and any saved files.

        AuthorizedDict fields:
            credential_id: String form of the credential UUID used for the
                authorization.
            character_id: Numeric EVE character ID associated with the access
                token.
            character_name: Human-readable EVE character name associated with
                the access token.
            access_token: Bearer token value that can be used for authorized
                ESI requests.
            expires_at: Unix epoch timestamp, in seconds, when the access
                token expires.
    """
    if quiet:
        messenger = Console(stderr=True, quiet=True)
    else:
        messenger = Console(stderr=True)

    json_object: dict[str, object] = {}
    if json_args is not None:
        json_text = read_input_text(json_args)
        try:
            json_object = msgspec.json.decode(json_text, type=dict[str, object])
        except msgspec.DecodeError as exc:
            raise typer.BadParameter(
                format_input_validation_error(exc, fields=_ARGUMENT_FIELDS),
                param_hint="--from",
            ) from exc
        if "cred_id" in json_object or "cred_name" in json_object:
            raise typer.BadParameter(
                "Legacy JSON credential selectors are not supported; use "
                "credential_id and credential_name.",
                param_hint="--from",
            )
    combined: dict[str, object] = {
        "min_seconds": 300,
        **json_object,
    }
    if credential_id is not None:
        combined["credential_id"] = credential_id
    if credential_name is not None:
        combined["credential_name"] = credential_name
    if character_id is not None:
        combined["character_id"] = character_id
    if min_seconds is not None:
        combined["min_seconds"] = min_seconds
    try:
        arguments = msgspec.convert(combined, type=_Arguments, strict=True)
    except msgspec.ValidationError as exc:
        raise typer.BadParameter(
            format_input_validation_error(exc, fields=_ARGUMENT_FIELDS)
        ) from exc
    require_credential_selector(
        credential_id=arguments.get("credential_id"),
        credential_name=arguments.get("credential_name"),
    )
    output_path = validate_output_path(file_out, overwrite=overwrite)
    settings = get_auth_manager_settings_from_context(ctx)
    try:
        with EveAuthManager(settings) as auth_manager:
            authorized_dict = auth_manager.get_authorization_payload(
                credential_id=arguments.get("credential_id"),
                credential_name=arguments.get("credential_name"),
                character_id=arguments["character_id"],
                min_seconds=arguments["min_seconds"],
            )
    except (CredentialNotFoundError, CharacterNotFoundError) as exc:
        typer.echo(f"Authorization failed: {exc}", err=True)
        raise typer.Exit(1) from exc
    except TokenRefreshError as exc:
        typer.echo("Authorization failed: Token refresh failed.", err=True)
        raise typer.Exit(1) from exc
    except (DecodeTokenError, CharacterIdentityMismatchError) as exc:
        typer.echo("Authorization failed: Token validation failed.", err=True)
        raise typer.Exit(1) from exc
    authorized_root = msgspec.convert(authorized_dict, type=AuthorizedDict, strict=True)
    output_bytes = msgspec.json.encode(authorized_root)
    if indent is not None:
        output_bytes = msgspec.json.format(output_bytes, indent=indent)
    output_json = output_bytes.decode("utf-8")
    if output_path is None:
        print(output_json)
    else:
        out_path = save_text_file(
            text=output_json,
            directory=output_path.parent,
            filename=output_path.name,
            overwrite=overwrite,
        )
        messenger.print(f"AuthorizedDict saved to {out_path}")
