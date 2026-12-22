# Python API

The Python API manages EVE SSO credentials and authorized characters, stores
authorization state in SQLite, refreshes and revokes tokens, and produces
an access-token payload suitable for authenticated ESI requests.

Import maintained public names from `pfmsoft.eve_auth_manager`. The package
loads public names lazily, along with any modules their implementations need.
The signature blocks below describe the API; they are not executable examples.

## Importing the public API

```python
from pfmsoft.eve_auth_manager import (
    EveAuthManager,
    EveAuthManagerSettings,
    SqliteAuthManager,
    create_eve_auth_manager,
    get_settings,
    initialize_app,
)
```

The package also exports public models, protocol and domain exceptions,
name lookup, maintenance functions, `MinSeconds`, `HostIdentity`, and
`build_user_agent`. Names that are implementation details of credential,
token, or callback handling are not listed here unless they are part of the
public export set.

`AuthManagerError` is the base for domain errors, not the public OAuth token
exceptions such as `TokenRefreshError` and `TokenRevocationError`. Catch the
token exceptions separately when handling those failures.

## Settings and application lifecycle

`get_settings()` resolves paths and reads configuration without creating
directories or files.

```text
get_settings(
    application_directory: Path | None = None,
    *,
    load_config: bool = True,
) -> EveAuthManagerSettings
```

When `application_directory` is omitted, the application directory is
resolved from the `PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY`
environment variable, `.env.dev`, `.env`, or the platform default.
Environment resolution follows that precedence. A declaration without `=`
in `.env.dev` masks the `.env` value and selects the platform default when
the process environment does not set the variable. See
[Configuration](configuration.md#select-the-application-directory) for details.
The returned settings contain:

- `application_directory`: the resolved app directory
- `authorization_database_path`: `<application-directory>/eve_auth_manager.sqlite`
- `logging_directory`: `<application-directory>/logs`
- `log_level`: one of `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`

Settings resolution is side-effect free. Use `initialize_app()` to create
the application directory, default config, and logging directory, and to
reload the effective config:

```text
initialize_app(settings: EveAuthManagerSettings) -> EveAuthManagerSettings
```

Use `initialize_config()` only if the application directory already exists
and only the config file is needed:

```text
initialize_config(settings: EveAuthManagerSettings) -> None
get_config_path(settings: EveAuthManagerSettings) -> Path
reset_config(settings: EveAuthManagerSettings) -> None
read_config_file(path: Path) -> dict[str, object]
merge_config_settings(
    settings: EveAuthManagerSettings,
    values: Mapping[str, object],
) -> EveAuthManagerSettings
```

A minimal embedded setup is:

```python
from pfmsoft.eve_auth_manager import (
    create_eve_auth_manager,
    get_settings,
    initialize_app,
)

settings = initialize_app(get_settings())

with create_eve_auth_manager(settings) as manager:
    credentials = manager.list_credentials()
```

`create_eve_auth_manager()` only creates a service for a resolved settings
snapshot; it does not resolve settings, initialize files, or open the database:

```text
create_eve_auth_manager(
    settings: EveAuthManagerSettings,
    *,
    host_identity: Sequence[HostIdentity] | None = None,
) -> EveAuthManager
```

For a settings-independent service, construct `EveAuthManager` directly:

```text
EveAuthManager(
    database_path: str | Path,
    *,
    host_identity: Sequence[HostIdentity] | None = None,
)
```

`EveAuthManager` and `SqliteAuthManager` implement context-manager lifecycle.
Entering creates a missing database, opens the SQLite connection and HTTP
resources, and fetches OAuth metadata from EVE SSO if the cache is missing or
stale. This fetch can fail even when the intended operation only lists stored
data, after the database has been created. Exiting closes the resources; do
not call service methods after the context has exited.

## Embed the Typer commands

The reusable command tree contains `credentials`, `characters`, and `util`.
The standalone `authorize` and `version` commands are not included. An
embedding host owns settings initialization and logging, and supplies
settings in the Typer context under `SETTINGS_KEY`:

```python
import typer

from pfmsoft.eve_auth_manager import get_settings, initialize_app
from pfmsoft.eve_auth_manager.cli import app as eve_auth_commands
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY

app = typer.Typer()


@app.callback()
def initialize(ctx: typer.Context) -> None:
    settings = initialize_app(get_settings())
    ctx.ensure_object(dict)[SETTINGS_KEY] = settings


app.add_typer(eve_auth_commands, name="eve-auth")

if __name__ == "__main__":
    app()
```

The host should configure its own logging. If it needs to recover from a
malformed config using the embedded config-reset command, it must resolve
settings with `get_settings(load_config=False)` instead of calling
`initialize_app()` first.

## Host identity

`HostIdentity` is a `TypedDict` for a primary application or an additional
host/dependency identity:

```python
from typing import NotRequired, ReadOnly, TypedDict


class HostIdentity(TypedDict):
    product_name: ReadOnly[str]
    version: NotRequired[ReadOnly[str]]
    contact: NotRequired[ReadOnly[str]]
```

The primary identity passed first must include `version` and `contact`.
Later identities may include or omit both. Pass a host chain ordered from
the embedding application to Eve Auth's dependencies:

```python
from pfmsoft.eve_auth_manager import (
    HostIdentity,
    create_eve_auth_manager,
    get_settings,
    initialize_app,
)

host_identity: list[HostIdentity] = [
    {
        "product_name": "ExampleGameBot",
        "version": "1.2.0",
        "contact": "https://example.invalid/contact",
    },
    {"product_name": "ExampleOAuthPlugin", "version": "2.0"},
]

settings = initialize_app(get_settings())
with create_eve_auth_manager(settings, host_identity=host_identity) as manager:
    pass
```

Identity values must be HTTP-visible ASCII where required: `product_name`
and `version` use HTTP token characters, while `contact` is printable ASCII.
The primary application's `version` and `contact` are required.
`build_user_agent()` formats a complete identity chain:

```text
build_user_agent(identities: Sequence[HostIdentity]) -> str
```

An explicit empty chain raises `ValueError`. Eve Auth appends its own
product identity to host chains used for outbound requests.

## Credential operations

`EsiAppCredential` represents application registration data:

```text
EsiAppCredential(
    *,
    name: str,
    description: str,
    clientId: str,
    clientSecret: str,
    callbackUrl: str,
    scopes: list[str] = [],
)
```

The `scopes` default is a new empty list. `AuthCredential` adds
`credential_id: UUID` and `created_at: int` while retaining the fields above.

The high-level service methods are:

```text
manager.add_credential(credential: EsiAppCredential) -> CredentialIdentity
manager.get_credential(
    *,
    credential_id: UUID | None = None,
    credential_name: str | None = None,
) -> AuthCredential
manager.list_credentials() -> list[AuthCredential]
manager.count_authorized_characters(*, credential_id: UUID) -> int
manager.remove_credential(*, credential_id: UUID) -> CredentialIdentity
```

At least one `get_credential()` selector is required. If both are supplied,
`credential_id` takes precedence. Credential names are looked up exactly
through the SQLite manager.

Credential IDs are deterministic UUID5 values derived from the EVE application
client ID. Adding an existing client ID or credential name raises
`sqlite3.IntegrityError` rather than updating it. Missing credentials raise
`CredentialNotFoundError`; missing characters raise `CharacterNotFoundError`.

```python
from pfmsoft.eve_auth_manager import (
    EsiAppCredential,
    create_eve_auth_manager,
    get_settings,
    initialize_app,
)

credential = EsiAppCredential(
    name="example-app",
    description="Local documentation example",
    clientId="<registered-client-id>",
    clientSecret="<registered-client-secret>",
    callbackUrl="http://127.0.0.1:8080/callback",
    scopes=["esi-skills.read_skills.v1"],
)

settings = initialize_app(get_settings())
with create_eve_auth_manager(settings) as manager:
    identity = manager.add_credential(credential)
    stored = manager.get_credential(credential_id=identity.credential_id)
```

Replace the placeholders before running this example; it stores a credential
in the configured database and can contact EVE SSO. `stored` contains the
plaintext client secret, so do not log or serialize full credential objects.
See [Security](security.md).

Removing a credential revokes associated character refresh tokens remotely,
then deletes the credential. Some authorizations may already have been revoked
and removed locally if a later request fails.

## Character operations

The high-level character methods are:

```text
manager.get_character(
    *,
    credential_id: UUID,
    character_id: int,
) -> AuthorizedCharacter
manager.list_characters(
    *,
    credential_id: UUID,
) -> list[AuthorizedCharacter]
manager.list_character_identities(
    *,
    credential_id: UUID,
) -> list[CharacterIdentity]
manager.refresh_character(
    *,
    credential_id: UUID,
    character_id: int,
    min_seconds: MinSeconds = 300,
) -> AuthorizedCharacter
manager.refresh_characters(
    *,
    credential_id: UUID,
    character_ids: set[int] | None = None,
    min_seconds: MinSeconds = 300,
) -> list[AuthorizedCharacter]
manager.revoke_characters(
    *,
    credential_id: UUID,
    character_ids: set[int] | None = None,
) -> list[CharacterIdentity]
```

For bulk refresh and revoke methods, `None` selects every character for the
credential, while an empty set selects no characters. A bulk request with
specified IDs raises `CharactersNotFoundError` if any requested character
is missing.

`refresh_character()` and `refresh_characters()` accept `min_seconds` values
from `0` through `1200`, or `-1` to force a refresh. Other integer values
and non-integers raise `ValueError`. For values from `0` through `1200`, if the
stored token already has at least `min_seconds` remaining, it is returned
unchanged. A concurrently refreshed token may also be returned without another
request, including with `-1`.
Bulk refresh may persist earlier updates before a later request fails.
Even for a single character, a failed request or later validation or storage
failure may occur after the provider rotates the refresh token, leaving the
stored token unusable. See [Troubleshooting](troubleshooting.md#token-refresh-or-revocation-fails).

`OauthToken.expires_in` is the original lifetime from the token response; it
does not decrease over time. Use `AuthorizedCharacter.expires_in` to obtain
the current remaining lifetime.

```python
from pfmsoft.eve_auth_manager import (
    create_eve_auth_manager,
    get_settings,
    initialize_app,
)

settings = get_settings(application_directory=None)
settings = initialize_app(settings)

with create_eve_auth_manager(settings) as manager:
    credential = manager.get_credential(credential_name="example-app")
    character = manager.refresh_character(
        credential_id=credential.credential_id,
        character_id=123456789,
        min_seconds=-1,
    )
```

Do not repeat refreshes across multiple processes that share a database.
The refresh lock is process-local. Cross-process coordination is the
embedding application's responsibility. See [Security](security.md).

## Authorization callback and state verification

`authorize_character()` accepts a caller-provided callback for opening the
authorization URL and obtaining the authorization code:

```text
manager.authorize_character(
    *,
    character_id: int,
    get_authorization_code: Callable[[str, str, str], str],
    credential_id: UUID | None = None,
    credential_name: str | None = None,
) -> CharacterAuthorizationResult
```

The callback receives `(authorization_url, callback_url, expected_state)`.
It must verify the callback state before returning the authorization code.
The callback can return an empty string; in that case Eve Auth raises
`AuthorizationCodeNotReceivedError` and performs no token exchange.

The service also validates the returned access token and rejects it if it
belongs to a character ID other than `character_id`; no mismatched character
is stored. If the character is already authorized for the credential, the
service returns its existing identity without calling the callback.

After token issuance, a validation, identity, or storage failure may leave an
authorization active remotely without a local record. The service does not
revoke the newly issued token in these cases. Check the EVE account's
authorized applications and revoke unwanted access there if available; a
local revoke command cannot target an authorization that was not stored.

A callback can use the lower-level local listener helper:

```python
import webbrowser

from pfmsoft.eve_auth_manager import (
    create_eve_auth_manager,
    get_settings,
    initialize_app,
)
from pfmsoft.eve_auth_manager.auth.request_authentication_code import (
    start_web_server_and_listen_for_code,
)


def receive_code(
    authorization_url: str,
    callback_url: str,
    expected_state: str,
) -> str:
    if not webbrowser.open(authorization_url):
        print(f"Visit: {authorization_url}")
    return start_web_server_and_listen_for_code(
        redirect_url=callback_url,
        expected_state=expected_state,
        timeout_seconds=120,
    )


settings = initialize_app(get_settings())
with create_eve_auth_manager(settings) as manager:
    result = manager.authorize_character(
        character_id=123456789,  # Replace with your character ID.
        credential_name="example-app",  # Replace with your credential name.
        get_authorization_code=receive_code,
    )
print(result.character_name)
```

The listener verifies the callback query's `state`, `code`, and OAuth error
fields. It raises `ValueError` for OAuth errors, missing state, mismatched
state, or missing code; `TimeoutError` after the timeout; and `RuntimeError`
if a callback completes without a code. The callback URL must match the URL
registered for the EVE application. The local listener binds its host and port
and serves plain HTTP without TLS, even if the URL specifies HTTPS.

The callback helper itself verifies state. A custom callback must perform
equivalent verification and must never submit a code received with an unknown
or mismatched state.

## Authorization payload

`get_authorization_payload()` refreshes a character when required and returns
a `TypedDict` with just enough state for an authenticated ESI request:

```text
manager.get_authorization_payload(
    *,
    character_id: int,
    credential_id: UUID | None = None,
    credential_name: str | None = None,
    min_seconds: MinSeconds = 300,
) -> AuthorizedDict
```

The value is shaped as:

```python
from typing import TypedDict


class AuthorizedDict(TypedDict):
    credential_id: str
    character_id: int
    character_name: str
    expires_at: int
    access_token: str
```

`credential_id` is a string UUID. `expires_at` is a Unix timestamp.
The refresh token is not included.

```python
from pfmsoft.eve_auth_manager import (
    create_eve_auth_manager,
    get_settings,
    initialize_app,
)

settings = initialize_app(get_settings())

with create_eve_auth_manager(settings) as manager:
    payload = manager.get_authorization_payload(
        credential_name="example-app",
        character_id=123456789,
        min_seconds=300,
    )

headers = {"Authorization": f"Bearer {payload['access_token']}"}
```

The access token is sensitive. Do not print it, add it to logs or shell
history, or redirect it to a shared file. `-1` forces a refresh.

`get_character_attributes()` refreshes the token when needed and requests the
EVE character attributes endpoint, which requires the
`esi-skills.read_skills.v1` scope:

```text
manager.get_character_attributes(
    *,
    character_id: int,
    credential_id: UUID | None = None,
    credential_name: str | None = None,
    min_seconds: MinSeconds = 300,
) -> dict[str, object]
```

It raises `CharacterAttributesRequestError` when ESI rejects or returns
invalid JSON or a non-object response. It can also raise refresh, decode,
selector, and character-identity errors.

## Lower-level SQLite and protocol API

Use `SqliteAuthManager` for direct credential, character, OAuth metadata,
and resource access:

```text
SqliteAuthManager(
    db_path: str | Path,
    oauth_metadata_timeout: int = 604_800,
    *,
    host_identity: Sequence[HostIdentity] | None = None,
)
```

The default metadata cache lifetime is 604,800 seconds (seven days). Enter
the manager to open SQLite and configure the HTTP and JWKS resources:

```python
from pfmsoft.eve_auth_manager import SqliteAuthManager, get_settings, initialize_app

settings = initialize_app(get_settings())
db_path = settings.authorization_database_path
with SqliteAuthManager(db_path) as auth_manager:
    credentials = auth_manager.get_all_credentials()
    credential = auth_manager.get_credential(credential_name="example-app")
    characters = auth_manager.get_all_characters(credential.credential_id)
```

Properties and operations depend on initialization. Before context entry,
`session`, `oauth_metadata`, and `jwks_client` raise `RuntimeError`.

Important lower-level methods include:

```text
auth_manager.get_credential(
    *,
    credential_id: UUID | None = None,
    credential_name: str | None = None,
) -> AuthCredential
auth_manager.get_all_credentials() -> list[AuthCredential]
auth_manager.add_credential(
    credential: EsiAppCredential,
) -> dict[UUID, str]
auth_manager.remove_credential(
    credential_id: UUID,
) -> dict[UUID, str]
auth_manager.get_character(
    credential_id: UUID,
    character_id: int,
) -> AuthorizedCharacter
auth_manager.add_character(
    credential_id: UUID,
    character: AuthorizedCharacter,
) -> dict[int, str]
auth_manager.get_all_characters(
    credential_id: UUID,
) -> list[AuthorizedCharacter]
auth_manager.get_all_character_ids(
    credential_id: UUID,
) -> dict[int, str]
auth_manager.revoke_character(
    credential_id: UUID,
    character_id: int,
) -> dict[int, str]
auth_manager.revoke_characters(
    credential_id: UUID,
    character_ids: set[int] | None = None,
) -> dict[int, str]
auth_manager.refresh_character(
    credential_id: UUID,
    character_id: int,
    *,
    min_seconds: MinSeconds = 300,
) -> AuthorizedCharacter
auth_manager.refresh_characters(
    credential_id: UUID,
    character_ids: set[int] | None = None,
    *,
    min_seconds: MinSeconds = 300,
) -> list[AuthorizedCharacter]
```

`add_character()` replaces any stored authorization for the same credential
and character, including its token, without revoking the old token remotely.
The character's credential ID must match `credential_id`; otherwise it raises
`ValueError`. A missing credential raises `CredentialNotFoundError`.

Low-level bulk methods raise `CharactersNotFoundError` if any explicitly
requested character is missing. `revoke_character()` also removes the
authorization after the provider revocation request.

`AuthManagerProtocol` declares the implementation contract for credential,
character, refresh, revoke, session, OAuth metadata, and JWKS operations.
Use it for interface typing or dependency injection:

```python
from pfmsoft.eve_auth_manager import AuthManagerProtocol
```

It is a protocol, not a base class that initializes resources. Implementations
must satisfy both the method signatures and the domain-specific exceptions
listed below.

## Public models

The public domain models are:

- `EsiAppCredential`: app client credentials and scopes.
- `AuthCredential`: stored app credential plus `credential_id` and `created_at`.
- `OauthToken`: raw OAuth token response with typed accessors.
- `ValidatedToken`: validated JWT claims with typed character and expiry accessors.
- `AuthorizedCharacter`: credential ownership, character identity, expiry,
  and OAuth token state.
- `OAuthMetadataTD`: OAuth discovery document `TypedDict`.
- `OAuthMetadataTimestamped`: discovery metadata plus its cache timestamp.
- `AuthorizedDict`: public access-token payload.

`OauthToken` requires and validates `access_token`, `refresh_token`,
`expires_in`, and `token_type`. Its accessors are:

```python
oauth_token.access_token
oauth_token.refresh_token
oauth_token.expires_in
oauth_token.token_type
```

`ValidatedToken` requires the JWT claims `sub`, `name`, `iat`, and `exp`.
The `sub` claim must match `CHARACTER:EVE:<digits>`. Accessors are
`character_id`, `character_name`, `issued_at`, and `expires_at`.
Direct construction checks claim shapes only; it does not verify a signature
or authenticate the claims. Supply claims obtained from token verification.

`AuthorizedCharacter` includes `oauth_token`, an EVE character ID and name,
the owning credential ID, and `expires_at`. It also exposes:

```python
character.expires_in
character.auth_headers
character.access_token
```

`OAuthMetadataTimestamped` exposes `timestamp_instant`, `issuers`,
`authorization_endpoint`, `token_endpoint`, `jwks_uri`,
`revocation_endpoint`, `code_challenge_methods_supported`, and
`token_endpoint_auth_signing_alg_values_supported`.

The service result dataclasses are:

- `CredentialIdentity`: `credential_id`, `credential_name`
- `CharacterIdentity`: `character_id`, `character_name`
- `CharacterAuthorizationResult`: `credential_id`, `character_id`,
  `character_name`, `already_authorized`

## Errors

All package-specific auth-manager failures derive from `AuthManagerError`,
except the lower-level OAuth and token-validation exception classes listed
below.

| Exception | When raised |
| --- | --- |
| `CredentialNotFoundError` | A credential ID or name is missing |
| `CharacterNotFoundError` | An authorized character is missing for a credential |
| `CharactersNotFoundError` | One or more explicitly selected characters are missing |
| `CharacterIdentityMismatchError` | A validated token identifies a character other than the requested character |
| `AuthorizationCodeNotReceivedError` | An authorization callback returns no code |
| `AuthorizationCallbackError` | Public callback-failure type exposed by the package; callback wrapping is primarily used by CLI code |
| `CharacterAttributesRequestError` | ESI character attributes cannot be fetched or parsed |
| `NewTokenRequestError` | Authorization-code exchange fails |
| `TokenRefreshError` | Refresh exchange fails |
| `TokenRevocationError` | Revocation request fails |
| `TokenValidationError` | Lower-level token-validation setup or validation cannot complete |
| `DecodeTokenError` | JWT signature or claims cannot be decoded and validated |

Other operational exceptions include `ValueError` for missing or invalid
selectors and refresh thresholds, `RuntimeError` for uninitialized SQLite or
HTTP resources, `httpx2.HTTPError` or package exceptions for HTTP failures,
`sqlite3.Error` for maintenance operations, and `tomllib.TOMLDecodeError`
or `msgspec.ValidationError` for invalid settings or provider payloads.

## Exact-name entity lookup

`lookup_names()` performs an exact-name ESI universe lookup:

```text
lookup_names(
    names: list[str],
    *,
    host_identity: Sequence[HostIdentity] | None = None,
) -> NameLookupResult
```

At least one name is required. Matching is case-insensitive. The result is
a dictionary of ESI entity categories to entities:

```python
from typing import TypedDict


class NameLookupEntity(TypedDict):
    id: int
    name: str


NameLookupResult = dict[str, list[NameLookupEntity]]
```

Unmatched names do not appear in the result.
Malformed JSON raises `json.JSONDecodeError`, and invalid ESI response shapes
raise `msgspec.ValidationError`. HTTP failures raise `httpx2.HTTPError` (or a
raised HTTP-client exception).

## SQLite maintenance

Maintenance functions operate on an explicit database path:

```text
check_database(db_path: str | Path) -> list[str]
vacuum_database(db_path: str | Path) -> None
reset_database(db_path: str | Path) -> None
```

`check_database()` opens the database read-only and runs
`PRAGMA integrity_check`. A healthy database returns `["ok"]`.
`vacuum_database()` opens the database read/write and executes `VACUUM`.
Both can raise `sqlite3.Error`.

`reset_database()` is destructive:

1. It unlinks the existing database file.
2. It creates a new `SqliteAuthManager` at that path.
3. Entering that manager creates the schema and may initialize OAuth metadata.

It does not revoke tokens remotely. It discards credentials and
authorizations stored in the deleted SQLite file. Close other connections
before resetting, and do not assume a database remains if reinitialization
fails.

## Security and lifecycle boundaries

The SQLite database is an unencrypted plaintext secret store containing
application client secrets, access tokens, refresh tokens, character names,
and other authorization state. Eve Auth does not encrypt the database or
rewrite filesystem permissions. Protect the application directory and any
backups, copies, logs, and reports that contain database or payload data.
See [Security](security.md) and [Configuration](configuration.md).

Within one Python process, refresh operations for the same database,
credential, and character share an in-process lock. This does not coordinate
separate processes. Hosts that share a database must serialize refreshes
externally, including bulk refresh, forced refresh, and payload generation.
