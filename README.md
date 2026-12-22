# Eve Auth Manager

Eve Auth Manager is a CLI-first tool for acquiring, storing, retrieving,
refreshing, and revoking EVE Online ESI OAuth tokens.

It stores ESI application credentials and authorized character state in a local
SQLite database, and can emit fresh authorization payloads for use by other
tools and scripts.

The `docs/` source tree contains extended CLI, Python API, configuration, and
security guides.

## Features

- Store ESI application credentials in a local SQLite auth database.
- Add and manage authorized EVE characters.
- Refresh or revoke one character or all characters for a credential.
- Look up EVE entity IDs by exact name using the ESI universe IDs endpoint.
- Emit authorization JSON for other scripts and applications.
- Reset and recreate the auth database for clean development or test state.
- Use the SQLite-backed auth manager API for programmatic operations after
  initial CLI authorization.

## Requirements

- Python 3.15 or newer
- uv

## Installation

### Option 1: uv-managed project environment

Clone the repository and install the project plus development dependencies:

```bash
git clone https://github.com/DonalChilde/pfmsoft-eve-auth-manager.git
cd pfmsoft-eve-auth-manager
uv sync
```

Run the CLI with:

```bash
uv run eve-auth --help
```

### Option 2: Install from source

Install the project into your current Python environment:

```bash
git clone https://github.com/DonalChilde/pfmsoft-eve-auth-manager.git
cd pfmsoft-eve-auth-manager
python -m pip install .
```

For local development, editable install is also supported:

```bash
python -m pip install -e .
```

Then run:

```bash
eve-auth --help
```

## Configuration

The application directory determines the SQLite database and log locations.
By default, it is the platform-specific application data directory. The database
is named `eve_auth_manager.sqlite`, and logs are stored in its `logs` directory.

Set the directory for one command with an environment variable:

```bash
PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY=/tmp/eve-auth uv run eve-auth version
```

Or specify the top-level option before the command:

```bash
uv run eve-auth --application-directory /tmp/eve-auth version
```

The option overrides the environment variable, which overrides `.env.dev`,
`.env`, and then the platform default. The user config is
`<application-directory>/config.toml`; it accepts `log_level` with one of
`DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL`. Malformed files and
unsupported keys are reported rather than silently ignored. The configured
level is the root logging threshold; individual file and console handlers keep
their own output thresholds.

Settings resolution with `get_settings()` expands and resolves paths but does
not create files or directories. Standalone operational commands initialize
application directories and config before use; `eve-auth version` only
inspects settings. Embedded applications and Python callers can use
`initialize_app()` for the same setup, or call
`initialize_config()` when they only need the config file and have already
created its parent directory:

```python
from pfmsoft.eve_auth_manager import get_settings, initialize_app

settings = get_settings()
settings = initialize_app(settings)
```

### Security and token storage

The SQLite auth database is an **unencrypted plaintext secret store**. It
contains ESI application client credentials, OAuth access tokens, and OAuth
refresh tokens. Eve Auth Manager deliberately does not encrypt the database or
change permissions on caller-owned directories and existing files, so an
embedding application remains in control of its deployment and filesystem
policy.

Create or configure the application directory so it is accessible only to the
intended operating-system user or service account. For a private POSIX
installation, a typical choice is:

```bash
chmod 700 /path/to/eve-auth
chmod 600 /path/to/eve-auth/eve_auth_manager.sqlite
```

Apply equivalent owner or service-account ACLs on other platforms. Review
permissions before first use and after moving, copying, or restoring the
database. Processes that need to use the same database must run with matching
filesystem access. Do not place the database in a shared public directory
unless the directory and file are protected by an appropriate ACL.

This guidance also applies to database backups, temporary copies, shell
history, and command output. Detailed credential and character reports contain
secrets and should not be redirected to shared or world-readable files. Eve
Auth Manager does not securely erase deleted database pages or report files.

### Process and concurrency model

Eve Auth Manager currently supports token-refresh coordination within a
**single Python process**. Overlapping threads in that process share per-
character locks, so concurrent callers targeting the same database, credential,
and character do not submit duplicate refresh requests.

Multiple processes must not concurrently refresh the same character's token.
The SQLite database safely coordinates persisted writes, but its
compare-and-update protection only runs after an OAuth refresh request reaches
the provider. It cannot prevent two processes from submitting the same
rotating refresh token before either process has stored the replacement.
Depending on provider behavior, this can cause a refresh to fail or leave one
process observing a token rotated by another process.

This limitation applies to the standalone CLI and to applications embedding
`EveAuthManager` or `SqliteAuthManager`. Hosts that share one database must
serialize token-refresh operations externally, including bulk refreshes,
forced refreshes, authorization payload generation, and any other operation
that may refresh a token. Different application instances running in the same
OS process can still share the built-in coordination. Cross-process
coordination is planned for future multi-process support.

Outbound OAuth, JWKS, and ESI requests always identify Eve Auth Manager. Hosts
embedding the API can add their own runtime attribution without storing it in
Eve Auth configuration. The application's `EVE_AUTH_IDENTITY` and default
`USER_AGENT` constants are available from
`pfmsoft.eve_auth_manager.settings`:

```python
from pfmsoft.eve_auth_manager import (
    create_eve_auth_manager,
    HostIdentity,
    get_settings,
    initialize_app,
)

settings = get_settings()
settings = initialize_app(settings)
identities: list[HostIdentity] = [
    {
        "product_name": "MyGameBot",
        "version": "1.2",
        "contact": "admin@example.com",
    },
    {"product_name": "MyPlugin", "version": "2.0"},
]
with create_eve_auth_manager(settings, host_identity=identities) as manager:
    ...
```

`HostIdentity` is a `TypedDict`; callers can pass matching dictionaries without
constructing a class. List identities from the primary application to broader
dependencies. The first entry requires nonempty `product_name`, `version`, and
`contact` strings; later entries require `product_name` and may include
`version` and `contact`. Product names and versions must contain only HTTP token
characters. Contact values must contain only printable ASCII and are escaped
when formatted. Eve Auth's own identity is appended to the chain; when omitted,
its existing standalone User-Agent is unchanged. An explicitly empty chain is
invalid. The same optional chain can be passed to `SqliteAuthManager` or
`lookup_names`.

`create_eve_auth_manager()` accepts an already resolved settings snapshot and
does not call `get_settings()` or `initialize_app()` itself. It does not open
SQLite or create authorization storage; the database and OAuth resources open
when the returned manager enters its context.

Advanced callers can still construct the service directly with a database path:

```python
from pfmsoft.eve_auth_manager import EveAuthManager

with EveAuthManager("/path/to/eve_auth_manager.sqlite") as manager:
    ...
```

`HostIdentity` and the generic `build_user_agent` function are implemented by
`pfmsoft.eve_auth_manager.snippets.user_agent` and are also re-exported from the
package namespace. Unlike the application entry points above, the generic
builder requires an explicit nonempty identity chain and does not append Eve
Auth's identity automatically.

## CLI Overview

Top-level commands:

- `authorize`: Refresh a selected character if needed and emit an
  `AuthorizedDict` JSON payload.
- `credentials`: Add, list, and remove stored ESI application credentials.
- `characters`: Add, list, refresh, revoke, and run character attribute examples.
- `util`: Look up entity names and perform maintenance such as database reset.
- `version`: Show the installed CLI version and project URL.

Credential selectors use `--credential-id` and `--credential-name`; an ID takes
precedence if both are provided. For `authorize --from`, use the JSON fields
`credential_id` and `credential_name`. Explicit CLI options override the
corresponding JSON fields before validation, even if an overridden field is
invalid. Other JSON fields remain subject to validation; an ID still takes
precedence over a name. Authorization output uses `credential_id`.

Character IDs for `characters add`, `list`, and `refresh` now use
`--character-id` instead of a positional argument. The option is required for
`add` and optional for `list` and `refresh`; omitting it targets all characters
for the selected credential.

`authorize` and the character commands require a credential selector; if both
are omitted, they report a usage error on stderr and exit with status 2, even
in quiet mode. `credentials list` may omit both selectors to list everything.

Both list commands write reports to stdout by default or with `--to -`. Use
`--plain` for plain Markdown or `--to <path>` to save Markdown to a file;
existing files require `--overwrite`. `--quiet` suppresses informational
messages on stderr, not reports or errors. When no results exist, the commands
show an informational notice unless quiet mode is enabled.

Detailed credential reports contain the client secret; detailed character
reports contain access and refresh tokens. Protect stdout, redirected output,
and report files accordingly.

Reset deletes local credentials and character authorizations without revoking
tokens remotely; see the reset guidance below before doing so.

## Quick Start

### 1. Create `credentials.json` from EVE Developers

1. Go to <https://developers.eveonline.com/applications> and sign in.
1. Create a new ESI application, or open an existing one.
1. Copy the application JSON payload from the portal.
1. Save it locally as `credentials.json`.

Expected JSON shape:

```json
{
  "name": "My ESI App",
  "description": "Optional human-readable description",
  "clientId": "your_client_id",
  "clientSecret": "your_client_secret",
  "callbackUrl": "http://localhost:8080/callback",
  "scopes": ["scope1", "scope2"]
}
```

### 2. Inspect top-level help

```bash
uv run eve-auth --help
```

### 3. Check installed version

```bash
uv run eve-auth version
```

The output includes the installed version, project URL, and resolved application
settings.

### 4. Add ESI app credentials

From a JSON file:

```bash
uv run eve-auth credentials add --from ./credentials.json
```

From stdin:

```bash
cat ./credentials.json | uv run eve-auth credentials add --from -
```

Invalid credential JSON is reported as a usage error without printing supplied
field values. The same applies to invalid `authorize --from` JSON and missing
authorization arguments, including in quiet mode.
Input files must be UTF-8. When using `--from -`, pipe or redirect input rather
than entering it at an interactive terminal.
SQLite or database setup failures are reported on stderr without exposing
exception details.

### 5. List credentials

Summary:

```bash
uv run eve-auth credentials list
```

Detailed by credential ID:

```bash
uv run eve-auth credentials list --credential-id <credential-uuid>
```

`credentials list` and `credentials remove` report missing credentials on stderr
with exit status 1, including in quiet mode. Removal also reports characters
that disappear during associated token revocation.
If token revocation fails during removal, the credential remains, but some
characters may already have been revoked and removed locally. The failed
request may also have revoked a token remotely.

### 6. Authorize and add a character

```bash
uv run eve-auth characters add --character-id <character-id> --credential-id <credential-uuid>
# or
uv run eve-auth characters add --character-id <character-id> --credential-name <credential-name>
```

If the selected credential is not found, `characters add` reports the error on
stderr and exits with status 1, including in quiet mode.
Token request and decode failures are also reported on stderr without exception
details, and no character is stored. Callback timeout and malformed or
unavailable callback failures are reported without exception details.

### 7. Get an authorization payload

Use `authorize` to refresh a character if needed and emit an `AuthorizedDict`
JSON payload.

```bash
uv run eve-auth authorize --credential-name <credential-name> --character-id <character-id> --indent 2 --min-seconds 1200
```

`--min-seconds 1200` requests refresh behavior for the maximum supported token
lifetime window before a refresh is skipped.
Use `--min-seconds -1` to force a refresh regardless of the token's remaining
lifetime. Other accepted values range from 0 to 1200 seconds.

If the credential or character is not found, `authorize` reports the error on
stderr and exits with status 1, including in quiet mode.
Token refresh and token decode errors are also reported on stderr without
printing exception details or writing a payload.

Example output:

```json
{
  "credential_id": "credential UUID as a string",
  "character_id": 123456789,
  "character_name": "Character Name",
  "access_token": "ESI bearer token",
  "expires_at": 1735689600
}
```

Field meanings:

- `credential_id`: Credential UUID used for the authorization.
- `character_id`: EVE character ID associated with the token.
- `character_name`: EVE character name from the validated token.
- `access_token`: Bearer token to send in the `Authorization` header.
- `expires_at`: Unix timestamp, in seconds, when the access token expires.

You can paste the access token into the
[ESI API Explorer](https://developers.eveonline.com/api-explorer) to explore
authenticated endpoints.

Specific endpoints require scopes that were granted when the application
credentials were created.

### 8. Call the character attributes example

```bash
uv run eve-auth characters example --credential-id <credential-uuid> --character-id <character-id>
# or
uv run eve-auth characters example --credential-name <credential-name> --character-id <character-id>
```

The credential must have been authorized with the scope required by ESI for
character attributes, currently `esi-skills.read_skills.v1`. The command refreshes
the access token when needed and prints the ESI JSON response to stdout. Use
`--indent 2` to control JSON formatting.

### 9. List character authorizations

```bash
uv run eve-auth characters list --credential-id <credential-uuid>
```

For one character:

```bash
uv run eve-auth characters list --credential-id <credential-uuid> --character-id <character-id>
```

### 10. Refresh character tokens

Refresh all for a credential:

```bash
uv run eve-auth characters refresh --credential-id <credential-uuid>
```

Refresh one character:

```bash
uv run eve-auth characters refresh --credential-id <credential-uuid> --character-id <character-id>
```

The processed-character list is written to stdout even with `--quiet`.
It includes characters whose tokens did not need refreshing.
Token refresh and decode failures are reported on stderr without exception
details. When refreshing all characters, a failure may occur after some tokens
have already been refreshed.

### 11. Revoke character authorizations

Revoke all authorized characters for a credential:

```bash
uv run eve-auth characters revoke --credential-id <credential-uuid>
```

Revoke specific characters:

```bash
uv run eve-auth characters revoke --credential-id <credential-uuid> --character-id <id1> --character-id <id2>
```

The revoked-character list is written to stdout even with `--quiet`. Confirmation
prompts remain visible on stderr unless `--force` skips confirmation.
Missing credentials or requested characters are reported on stderr with exit
status 1 by the list, refresh, and revoke commands, including in quiet mode.
Revocation failures are reported without exception details. The failed request
may have revoked a token remotely; when multiple characters are targeted, some
may already have been revoked and removed locally.

### 12. Look up EVE entity IDs

```bash
uv run eve-auth util name-lookup --name Tritanium --name "Jane Capsuleer"
```

Names are matched exactly, without regard to case. Results are JSON grouped by
entity type, such as `characters` or `inventory_types`; unmatched names are
omitted. An empty result is `{}`. Use `--to <path>` to save JSON, `--overwrite`
to replace an existing file, or `--quiet` to suppress progress messages.
HTTP errors and invalid ESI responses are reported on stderr with exit status 1,
including in quiet mode; no result is written on failure.

The same lookup is available from Python without opening an auth database:

```python
from pfmsoft.eve_auth_manager import lookup_names

entities = lookup_names(["Tritanium", "Jane Capsuleer"])
print(entities)
```

### 13. Maintain the auth database

Check SQLite structural integrity:

```bash
uv run eve-auth util check
```

The command prints `ok` for a healthy database and reports errors with a
nonzero exit status. SQLite's integrity check does not check foreign-key
violations or validate the application schema.

Reclaim unused database pages after substantial deletions:

```bash
uv run eve-auth util vacuum
```

Both commands require an existing database and work without contacting EVE SSO.
Vacuum is never automatic; it can require additional disk space and may fail if
the database is busy. It is not a substitute for backups or secure deletion.
The same operations are available in Python:

```python
from pathlib import Path

from pfmsoft.eve_auth_manager import check_database, vacuum_database

database = Path("/path/to/eve_auth_manager.sqlite")
print(check_database(database))  # ["ok"] when SQLite reports no integrity errors
vacuum_database(database)
```

### 14. Reset the auth database

Reset permanently deletes all locally stored credentials and character
authorizations, then recreates the database. Close other database connections
first. This does **not** revoke tokens remotely; revoke authorizations before
resetting if required. Reinitialization may contact EVE SSO and can fail after
the old database has been deleted. Deleting the database is not secure erasure.
Filesystem, SQLite, and EVE SSO failures are reported on stderr with a warning
that the database may already have been deleted or partially recreated, even
when `--quiet` is used.

```bash
uv run eve-auth util reset --force
```

Omit `--force` to confirm interactively. The same destructive operation is
available to Python callers, who are responsible for confirmation:

```python
from pfmsoft.eve_auth_manager import reset_database

reset_database("/path/to/eve_auth_manager.sqlite")
```

### 15. Reset Eve Auth configuration

Config reset is separate from database reset. It replaces only
`config.toml`; an existing file is backed up to a timestamped sibling before
replacement using the `config.<timestamp>.toml.bak` name format. It does not
initialize logging or modify the database, tokens, or caches. Malformed TOML
can still be reset because the backup preserves the original bytes.

```bash
uv run eve-auth util config reset
```

The command confirms before replacing the file; `--force` skips confirmation.
Python callers can perform the same operation after resolving settings:

```python
from pfmsoft.eve_auth_manager import get_settings, reset_config

reset_config(get_settings(load_config=False))
```

## Using the API

The canonical Python imports come from `pfmsoft.eve_auth_manager`. The package
exports the service and its result types, settings and config lifecycle helpers, the
SQLite manager and protocol, domain models and exceptions, name lookup, and
SQLite maintenance functions. Host identity types and the User-Agent builder
are also public. Reusable TOML loading, initialization, backup, replacement, and
reset operations live in `pfmsoft.eve_auth_manager.snippets.toml_config`. OAuth
callback helpers remain in the `auth` modules.

Use the application service to authorize a character with a stored credential.
The callback must verify the returned OAuth state before returning the code;
the provided callback-server helper performs that verification.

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


def receive_code(url: str, callback_url: str, expected_state: str) -> str:
    if not webbrowser.open(url):
        print(f"Visit: {url}")
    return start_web_server_and_listen_for_code(
        redirect_url=callback_url, expected_state=expected_state, timeout_seconds=120
    )


settings = get_settings()
settings = initialize_app(settings)
with create_eve_auth_manager(settings) as manager:
    result = manager.authorize_character(
        credential_name="my-app",
        character_id=123456789,
        get_authorization_code=receive_code,
    )
print(result.character_name)
```

For an already-authorized character, retrieve an access-token payload directly:

```python
from pfmsoft.eve_auth_manager import (
    create_eve_auth_manager,
    get_settings,
    initialize_app,
)

settings = get_settings()
settings = initialize_app(settings)
with create_eve_auth_manager(settings) as manager:
    payload = manager.get_authorization_payload(
        credential_name="my-app", character_id=123456789, min_seconds=300
    )
```

The method refreshes the token when necessary and returns the same
`AuthorizedDict` fields as the CLI, without the refresh token. The access token
is sensitive; protect any output containing it. A credential ID takes
precedence when both credential selectors are provided.

The service also supports credential management:

```python
from pfmsoft.eve_auth_manager import (
    create_eve_auth_manager,
    get_settings,
    initialize_app,
)

settings = get_settings()
settings = initialize_app(settings)
with create_eve_auth_manager(settings) as manager:
    credentials = manager.list_credentials()
    credential = manager.get_credential(credential_name="my-app")
    count = manager.count_authorized_characters(credential_id=credential.credential_id)
```

Use `add_credential` with an `EsiAppCredential` to store a credential, and
`remove_credential(credential_id=...)` to remove it and revoke its associated
character tokens. Both return a `CredentialIdentity`. Retrieved credentials
include client secrets, so handle them securely.

For character management, resolve a credential and use the service methods:

```python
settings = get_settings()
settings = initialize_app(settings)
with create_eve_auth_manager(settings) as manager:
    credential = manager.get_credential(credential_name="my-app")
    identities = manager.list_character_identities(
        credential_id=credential.credential_id
    )
    character = manager.get_character(
        credential_id=credential.credential_id, character_id=123456789
    )
    refreshed = manager.refresh_character(
        credential_id=credential.credential_id, character_id=123456789
    )
```

`list_characters` and `refresh_characters` operate on a credential's characters.
`refresh_characters` and `revoke_characters` accept a `character_ids` set;
`None` selects all characters, while an empty set selects none. Revocation
invalidates tokens and removes the corresponding authorizations. Character
models include access and refresh tokens; `list_character_identities` returns
only IDs and names.

Other programmatic operations are available through the SQLite-backed auth
manager after credentials and characters have been added:

```python
from pfmsoft.eve_auth_manager import (
    SqliteAuthManager,
    get_settings,
    initialize_app,
)

settings = get_settings()
settings = initialize_app(settings)
db_path = settings.authorization_database_path

with SqliteAuthManager(db_path) as auth_manager:
    credential = auth_manager.get_credential(credential_name="my-app")
    characters = auth_manager.get_all_characters(credential.credential_id)

print([character.character_name for character in characters])
```

## Development

Set up the project:

```bash
uv sync
```

Run tests:

```bash
uv run pytest
```

Run coverage for the package:

```bash
uv run pytest tests/pfmsoft/eve_auth_manager --cov=src/pfmsoft/eve_auth_manager --cov-report=term-missing
```

Check formatting and linting:

```bash
uv run ruff format --check
uv run ruff check
```

Format Python files:

```bash
uv run ruff format
```

## License

MIT. See `LICENSE`.
