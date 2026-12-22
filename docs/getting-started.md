# Get started

Install Eve Auth Manager, register an ESI application, and authorize an EVE
character. The final command emits a JSON payload containing an access token.

## Prerequisites

- Python 3.15 or newer and either [uv](https://docs.astral.sh/uv/) or `pip`.
- An EVE Online account and access to
  [EVE Developers](https://developers.eveonline.com/applications).
- An ESI application with the scopes your intended ESI requests need, a
  registered callback URL, and its application credentials.
- A browser on the machine that can reach the callback listener. The CLI
  starts a local HTTP server on the registered callback host and port; choose
  a locally bindable HTTP callback and ensure its port is available.

The examples use a POSIX-compatible shell. Replace sample values with your
own; do not enter the example client ID or secret as real credentials. On
other shells, adapt variable assignment and quoting.

## 1. Install

For a uv-managed checkout:

```console
git clone https://github.com/DonalChilde/pfmsoft-eve-auth-manager.git
cd pfmsoft-eve-auth-manager
uv sync
uv run eve-auth --help
```

Alternatively, install from a checkout into your Python environment:

```console
python -m pip install .
eve-auth --help
```

The remaining commands use `uv run eve-auth`. If you installed with `pip`,
use `eve-auth` in its place.

## 2. Prepare application credentials

In EVE Developers, create or open an application, choose its callback URL and
scopes, and save its application JSON as a UTF-8 file named `credentials.json`.
Its fields have this shape:

```json
{
  "name": "My ESI App",
  "description": "Example application",
  "clientId": "REPLACE_WITH_CLIENT_ID",
  "clientSecret": "REPLACE_WITH_CLIENT_SECRET",
  "callbackUrl": "http://localhost:8080/callback",
  "scopes": ["esi-skills.read_skills.v1"]
}
```

The callback must match the one registered with EVE Developers. The example
scope is required for the optional character attributes example; choose scopes
appropriate for your own application. The `description` field is required but
may be empty; `scopes` may be omitted. Protect the file: it contains your client
secret. Do not commit it to a repository or share it.

## 3. Add the credential

```console
uv run eve-auth credentials add --from ./credentials.json
uv run eve-auth credentials list
```

The first command reports the added credential's name and generated UUID; the
second shows a summary. Commands initialize the application directory as
needed. See [Configuration](configuration.md) to choose its location and
[Security and operations](security.md) to protect it.

## 4. Authorize a character

If you do not know the numeric character ID, look it up by exact character
name, replacing the example name:

```console
uv run eve-auth util name-lookup --name "Jane Capsuleer"
```

Find the character's `id` in the `characters` results. Then set these variables
to that ID and the name in your credential JSON:

```console
CREDENTIAL_NAME="My ESI App"
CHARACTER_ID=123456789
uv run eve-auth characters add \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID"
```

The command opens an EVE SSO URL in your browser. If it cannot open a browser,
it prints the URL to visit. Sign in, select the intended character, and approve
the requested scopes. The local callback must arrive within 120 seconds by
default; `--timeout` changes that limit.

The command checks that the returned character matches `--character-id` and
stores the authorization. An already-authorized character is left unchanged.
Use `--no-browser-auto-open` to have the command print the URL instead.
See [Troubleshooting](troubleshooting.md) if the callback fails.

## 5. Obtain an authorization payload

```console
uv run eve-auth authorize \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID" --indent 2
```

The JSON response contains `credential_id`, `character_id`, `character_name`,
`access_token`, and `expires_at` (Unix seconds). The access token is sensitive:
keep terminal output and redirected files private. The command refreshes the
token if needed; it does not include the refresh token in the payload.

Next, explore [CLI commands](cli.md), use the [Python API](api.md), or review
[safe storage and refresh coordination](security.md).
