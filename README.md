## Eve Auth Manager

Eve Auth Manager is a CLI-first tool for acquiring, storing, retrieving,
refreshing, and revoking EVE Online ESI OAuth tokens.

It stores ESI application credentials and authorized character state in a local
SQLite database, and can emit fresh authorization payloads for use by other
tools and scripts.

The current command set is feature-stable for this version. Documentation and
usability improvements are still ongoing.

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

The option overrides the environment variable, which overrides `.env.dev` and
`.env` settings, followed by the platform default. Paths are expanded and
resolved; directories are created as needed. Embedded applications supply
settings through their Typer context instead of using the standalone option.

## CLI Overview

Top-level commands:

- `authorize`: Refresh a selected character if needed and emit an
  `AuthorizedDict` JSON payload.
- `credentials`: Add, list, and remove stored ESI application credentials.
- `characters`: Add, list, refresh, and revoke character authorizations.
- `util`: Look up entity names and perform maintenance such as database reset.
- `version`: Show the installed CLI version and project URL.

Credential selectors use `--credential-id` and `--credential-name`; an ID takes
precedence if both are provided. For `authorize --from`, use the JSON fields
`credential_id` and `credential_name`. Explicit CLI options override the
corresponding JSON fields before validation, even if an overridden field is
invalid. Other JSON fields remain subject to validation; an ID still takes
precedence over a name. Authorization output uses `credential_id`.

The former `display` commands and `--cred-id`/`--cred-name` options are no
longer accepted; use `credentials list`, `characters list`, and the selector
names above. Update `authorize` JSON inputs from `cred_id`/`cred_name` as well.
Python credential selector parameters now use `credential_id` and
`credential_name`. Credential ID model fields and the authorization payload use
`credential_id` rather than `cred_id`.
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

The SQLite schema has changed and existing databases are not migrated. Use a
new application directory or recreate the database before using this version.
Reset deletes local credentials and character authorizations without revoking
tokens remotely; see the reset guidance below before doing so.

## Quick Start

### 1. Create `credentials.json` from EVE Developers

1. Go to https://developers.eveonline.com/applications and sign in.
2. Create a new ESI application, or open an existing one.
3. Copy the application JSON payload from the portal.
4. Save it locally as `credentials.json`.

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

Example output:

```text
pfmsoft-eve-auth-manager version 0.4.6
Project URL: https://github.com/DonalChilde/pfmsoft-eve-auth-manager
```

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

### 5. Display credentials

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

### 8. Use the authorization payload in shell scripts

```bash
# Extract fields with Python.
AUTH_JSON="$(uv run eve-auth authorize --credential-id <credential-uuid> --character-id <character-id>)"
ACCESS_TOKEN="$(printf '%s' "$AUTH_JSON" | python -c "import sys, json; print(json.load(sys.stdin)['access_token'])")"
CHARACTER_ID="$(printf '%s' "$AUTH_JSON" | python -c "import sys, json; print(json.load(sys.stdin)['character_id'])")"
USER_AGENT="eve-auth-manager-readme-example/0.1"

curl -H "Authorization: Bearer $ACCESS_TOKEN" \
	-H "User-Agent: $USER_AGENT" \
	"https://esi.evetech.net/characters/$CHARACTER_ID/attributes/?datasource=tranquility"
```

```bash
# Extract fields with jq.
uv run eve-auth authorize --credential-id <credential-uuid> --character-id <character-id> \
	| jq -r '"\(.access_token) \(.character_id)"' \
	| {
			read -r ACCESS_TOKEN CHARACTER_ID
			USER_AGENT="eve-auth-manager-readme-example/0.1"
			curl -H "Authorization: Bearer $ACCESS_TOKEN" \
				-H "User-Agent: $USER_AGENT" \
				"https://esi.evetech.net/characters/$CHARACTER_ID/attributes/?datasource=tranquility"
		}
```

```bash
# Save output to a file and read it later.
uv run eve-auth authorize --credential-id <credential-uuid> --character-id <character-id> \
	> /tmp/eve-auth-authorized.json

ACCESS_TOKEN="$(jq -r '.access_token' /tmp/eve-auth-authorized.json)"
CHARACTER_ID="$(jq -r '.character_id' /tmp/eve-auth-authorized.json)"
USER_AGENT="eve-auth-manager-readme-example/0.1"

curl -H "Authorization: Bearer $ACCESS_TOKEN" \
	-H "User-Agent: $USER_AGENT" \
	"https://esi.evetech.net/characters/$CHARACTER_ID/attributes/?datasource=tranquility"
```

### 9. Use the authorization payload in Python

```python
# A Python script that accepts piped AuthorizedDict JSON from stdin.
import json
import sys
from urllib.request import Request, urlopen


authorized = json.load(sys.stdin)
access_token = authorized["access_token"]
character_id = authorized["character_id"]
user_agent = "eve-auth-manager-readme-example/0.1"

request = Request(
    url=(
        f"https://esi.evetech.net/characters/{character_id}/attributes/"
        "?datasource=tranquility"
    ),
    headers={"Authorization": f"Bearer {access_token}", "User-Agent": user_agent},
)

with urlopen(request) as response:
    print(response.read().decode("utf-8"))
```

```bash
# Example invocation for the Python script above.
uv run eve-auth authorize --credential-id <credential-uuid> --character-id <character-id> \
	| python ./esi_attributes_from_authorize.py
```

```python
# A PEP 723 Python script that accepts piped AuthorizedDict JSON from stdin.
# /// script
# requires-python = ">=3.15"
# dependencies = [
#   "httpx2>=2.5.0",
#   "typer>=0.26.8",
# ]
# ///

import json
import sys

import typer
from httpx2 import Client


def main() -> None:
    authorized = json.load(sys.stdin)
    access_token = authorized["access_token"]
    character_id = authorized["character_id"]
    user_agent = "eve-auth-manager-readme-example/0.1"
    url = (
        f"https://esi.evetech.net/characters/{character_id}/attributes/"
        "?datasource=tranquility"
    )
    headers = {"Authorization": f"Bearer {access_token}", "User-Agent": user_agent}
    with Client(headers=headers) as client:
        response = client.get(url)
        response.raise_for_status()

    typer.echo(response.text)


if __name__ == "__main__":
    typer.run(main)
```

```bash
# Example invocation for the PEP 723 script above.
uv run eve-auth authorize --credential-id <credential-uuid> --character-id <character-id> \
	| uv run ./esi_attributes_from_authorize.py
```

### 10. Display character authorizations

```bash
uv run eve-auth characters list --credential-id <credential-uuid>
```

For one character:

```bash
uv run eve-auth characters list --credential-id <credential-uuid> --character-id <character-id>
```

### 11. Refresh character tokens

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

### 12. Revoke character authorizations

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

### 13. Look up EVE entity IDs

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

### 14. Maintain the auth database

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

### 15. Reset the auth database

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

## Using the API

The canonical Python imports come from `pfmsoft.eve_auth_manager`. The package
exports the service and its result types, settings and `get_settings`, the
SQLite manager and protocol, domain models and exceptions, name lookup, and
SQLite maintenance functions. OAuth callback helpers remain in the `auth`
modules.

Use the application service to authorize a character with a stored credential.
The callback must verify the returned OAuth state before returning the code;
the provided callback-server helper performs that verification.

```python
import webbrowser

from pfmsoft.eve_auth_manager import EveAuthManager, get_settings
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
with EveAuthManager(settings.authorization_database_path) as manager:
    result = manager.authorize_character(
        credential_name="my-app",
        character_id=123456789,
        get_authorization_code=receive_code,
    )
print(result.character_name)
```

For an already-authorized character, retrieve an access-token payload directly:

```python
from pfmsoft.eve_auth_manager import EveAuthManager, get_settings

with EveAuthManager(get_settings().authorization_database_path) as manager:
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
from pfmsoft.eve_auth_manager import EveAuthManager, get_settings

with EveAuthManager(get_settings().authorization_database_path) as manager:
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
with EveAuthManager(get_settings().authorization_database_path) as manager:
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
from pfmsoft.eve_auth_manager import SqliteAuthManager, get_settings

db_path = get_settings().authorization_database_path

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
uv run pytest tests/eve_auth_manager --cov=src/eve_auth_manager --cov-report=term-missing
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

## Testing

The automated test suite currently covers the full `src/eve_auth_manager`
package with complete statement and branch coverage.

## License

MIT. See `LICENSE`.
