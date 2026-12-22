# Eve Auth Manager

Eve Auth Manager helps EVE Online applications acquire, store, refresh, and
revoke ESI authorization tokens. Use the `eve-auth` CLI or embed the Python API
to manage application credentials and character authorizations in a local
SQLite database.

## Features

- Manage ESI application credentials and authorized characters.
- Refresh or revoke character authorizations.
- Emit authorization JSON for other tools and applications.
- Look up EVE entity IDs by exact name.
- Check, vacuum, or reset the authorization database.

## Requirements and installation

Python 3.15 or newer is required. Clone the repository and install with
[uv](https://docs.astral.sh/uv/):

```console
git clone https://github.com/DonalChilde/pfmsoft-eve-auth-manager.git
cd pfmsoft-eve-auth-manager
uv sync
uv run eve-auth --help
```

Alternatively, install from a checkout with `python -m pip install .` and run
`eve-auth` directly. The examples below use `uv run eve-auth`.

## Security

The SQLite database is an **unencrypted plaintext secret store** containing
client credentials, access tokens, and refresh tokens. Restrict access to the
application directory, database, backups, credential files, and token-bearing
output. Detailed credential and character reports also contain secrets.

Refresh coordination is limited to a **single Python process**. If multiple
processes share a database, externally serialize operations that may refresh
the same character, including authorization payload generation.

Database reset deletes local credentials and authorizations without revoking
tokens remotely. Read [Security and operations][security] before working with
real credentials or using destructive commands.

## Quick start

1. In [EVE Developers](https://developers.eveonline.com/applications), create
   an application with the scopes you need and a registered callback URL. The
   CLI starts a local HTTP listener on that callback host and port; choose a
   locally bindable URL reachable by your browser.

1. Save the application JSON as a UTF-8 file named `credentials.json`. It
   contains a client secret: protect it and do not commit or share it. See
   [Get started][getting-started] for the expected fields.

1. Add the credential and list its summary:

   ```console
   uv run eve-auth credentials add --from ./credentials.json
   uv run eve-auth credentials list
   ```

1. In a POSIX-compatible shell, replace the example values with the credential
   name and numeric EVE character ID:

   ```console
   CREDENTIAL_NAME="My ESI App"
   CHARACTER_ID=123456789
   uv run eve-auth characters add \
     --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID"
   ```

   The command opens EVE SSO in a browser and waits for the callback. Sign in
   as the selected character and approve the requested scopes. Use
   `--no-browser-auto-open` to print the URL instead.

1. Obtain an authorization payload:

   ```console
   uv run eve-auth authorize \
     --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID" --indent 2
   ```

   The JSON contains the credential ID, character ID and name, access token,
   and expiration time. The access token is sensitive; protect the terminal
   and any redirected output.

For character ID lookup, callback setup, and troubleshooting, see the complete
[getting-started guide][getting-started].

## Python API

Initialize the application and use a manager as a context manager:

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

Entering the manager opens the database and may contact EVE SSO to obtain
OAuth metadata. See the [Python API guide][api] for lifecycle details,
authorization, and token handling.

## Documentation

The documentation source is available on the current documentation branch:

- [Get started][getting-started]
- [CLI guide][cli]
- [Python API][api]
- [Configuration]
- [Security and operations][security]
- [Troubleshooting]

## Development

In a checkout with development dependencies installed:

```console
uv run pytest
uv run ruff check
uv run ruff format --check
```

See the [development workflow][workflow] for contribution and release
instructions, and [Troubleshooting] for documentation preview
and build commands.

## License

MIT. See [LICENSE].

[api]: https://github.com/DonalChilde/pfmsoft-eve-auth-manager/blob/31-improve-documentation/docs/api.md
[cli]: https://github.com/DonalChilde/pfmsoft-eve-auth-manager/blob/31-improve-documentation/docs/cli.md
[configuration]: https://github.com/DonalChilde/pfmsoft-eve-auth-manager/blob/31-improve-documentation/docs/configuration.md
[getting-started]: https://github.com/DonalChilde/pfmsoft-eve-auth-manager/blob/31-improve-documentation/docs/getting-started.md
[license]: https://github.com/DonalChilde/pfmsoft-eve-auth-manager/blob/31-improve-documentation/LICENSE
[security]: https://github.com/DonalChilde/pfmsoft-eve-auth-manager/blob/31-improve-documentation/docs/security.md
[troubleshooting]: https://github.com/DonalChilde/pfmsoft-eve-auth-manager/blob/31-improve-documentation/docs/troubleshooting.md
[workflow]: https://github.com/DonalChilde/pfmsoft-eve-auth-manager/blob/31-improve-documentation/dev/docs/workflow.md
