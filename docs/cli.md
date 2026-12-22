# CLI guide

Use `eve-auth` to manage ESI credentials and character authorizations. For an
end-to-end first use, start with [Get started](getting-started.md).

Commands below assume a uv-managed checkout; if installed with `pip`, omit
`uv run`. Replace example names and IDs with your own. Use `--help` on any
command for its full options:

```console
uv run eve-auth --help
uv run eve-auth characters add --help
```

In the standalone CLI, nested `--help` commands can initialize the application
directory, config file, and logging before displaying help.

Set the application directory before the command when needed:

```console
uv run eve-auth --application-directory /path/to/private/eve-auth credentials list
```

See [Configuration](configuration.md) for directory precedence and settings.

## Select credentials and characters

Character commands, `authorize`, and `credentials list` accept
`--credential-id` (a UUID) or `--credential-name`. If both are given, the ID
takes precedence. Character commands and `authorize` require a credential
selector; for `authorize` it can also come from `--from` JSON. Without a
selector, `credentials list` shows all credentials. `credentials remove`
instead requires the credential UUID as a positional argument. Character IDs
are numeric EVE IDs.

In the examples, set these shell variables to your own values:

```console
CREDENTIAL_NAME="My ESI App"
CHARACTER_ID=123456789
CREDENTIAL_ID="00000000-0000-0000-0000-000000000000"
```

The UUID above is only a placeholder; obtain your actual UUID from
`credentials list`.

## Credentials

Add a credential from a UTF-8 EVE Developers JSON file or stdin:

```console
uv run eve-auth credentials add --from ./credentials.json
uv run eve-auth credentials add --from - < ./credentials.json
```

See [Get started](getting-started.md#2-prepare-application-credentials) for
the field names and setup. Do not share the file: it contains a client secret.

List all credentials, or select one for a detailed report:

```console
uv run eve-auth credentials list
uv run eve-auth credentials list --credential-name "$CREDENTIAL_NAME"
```

!!! warning "Detailed reports contain the client secret"

    Protect the terminal and any output files. A character's detailed report
    similarly contains access and refresh tokens.

To remove a credential, supply its UUID as a positional argument:

```console
uv run eve-auth credentials remove "$CREDENTIAL_ID"
```

**Removal has no confirmation prompt.** It revokes associated character
authorizations before deleting the credential. Revocation can partially
succeed; if it fails, the credential remains but some character
authorizations may already be gone. A failed request may also have revoked a
token remotely. Review [security and operations](security.md) first.

## Characters

Authorize a character:

```console
uv run eve-auth characters add \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID"
```

The command opens a browser by default and waits up to 120 seconds for the
local callback. Use `--no-browser-auto-open` to print the URL, or `--timeout`
to change the wait. The listener binds the host and port from the registered
callback URL and serves plain HTTP without TLS. The returned character must
match the requested ID. Existing authorizations are left unchanged.

List all characters for a credential, or a detailed report for one:

```console
uv run eve-auth characters list --credential-name "$CREDENTIAL_NAME"
uv run eve-auth characters list \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID"
```

Refresh one character, or omit `--character-id` to process all for the
credential:

```console
uv run eve-auth characters refresh \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID"
```

`--min-seconds` controls the minimum remaining access-token lifetime. The
default is 300; accepted values are 0 through 1200, or `-1` to force a
refresh. Characters with enough lifetime are returned unchanged, but still
appear in the processed list. Bulk refresh can partially succeed.

Revoke one character:

```console
uv run eve-auth characters revoke \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID"
```

Repeat `--character-id` for multiple characters. Omitting it targets **all**
characters for the credential. The command confirms before revocation;
`--force` skips confirmation. Declining confirmation exits nonzero without
revoking characters. Revocation removes the local authorization and can
partially succeed. See [revocation and reset](security.md#revocation-removal-and-reset).

For an example authenticated ESI request, the following prints character
attributes as JSON. The credential must have been authorized with
`esi-skills.read_skills.v1`:

```console
uv run eve-auth characters example \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID"
```

## Authorization payload

```console
uv run eve-auth authorize \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID" --indent 2
```

The JSON contains `credential_id` (string UUID), `character_id` (integer),
`character_name`, `access_token`, and `expires_at` (Unix seconds). It excludes
the refresh token, but the access token itself is sensitive.

`--min-seconds` uses the refresh rules described above. `--to` writes JSON to
a file instead of stdout; `--overwrite` permits replacing an existing file.
`--from` accepts an input JSON object or `-` for stdin, with fields
`credential_id`, `credential_name`, `character_id`, and `min_seconds`.
Explicit CLI options override their corresponding JSON fields before
validation; a credential ID still takes precedence over a name. For example,
a JSON `credential_id` wins over `--credential-name`; omit the JSON ID to
select by the CLI name.

## Reports, output, and errors

`credentials list` and `characters list` produce Markdown reports. Without
`--to`, or with `--to -`, output goes to stdout and is rendered with Rich.
Use `--plain` for plain Markdown, or `--to PATH` for a file. Existing output
files require `--overwrite`. Empty summary lists exit successfully and may
show an informational notice.

Where supported, `--quiet` suppresses informational messages, not results or
errors. Missing selectors are usage errors; missing credentials or characters
and token failures are reported on stderr with a nonzero exit. `--quiet` does
not make secret-bearing output safe to share.

## Entity lookup

```console
uv run eve-auth util name-lookup --name Tritanium --name "Jane Capsuleer"
```

The ESI lookup matches exact names without regard to case. Results are JSON
grouped by entity category; unmatched names are omitted and no matches produce
`{}`. Use `--indent`, `--to`, `--overwrite`, or `--quiet` as needed.
This operation contacts ESI but does not require an authorization.

## Database maintenance

```console
uv run eve-auth util check
uv run eve-auth util vacuum
```

Both require an existing database and work without contacting EVE SSO. A
healthy SQLite integrity check prints `ok`; it does not check foreign-key
violations or validate the application schema. Vacuum may require extra disk
space and can fail if the database is busy. It is not secure deletion.

`uv run eve-auth util reset` prompts before deleting and recreating the
database; `--force` skips confirmation, and `--quiet` requires `--force`.
Reset does **not** revoke tokens remotely and can fail after deleting the old
database. Close other connections and read
[the reset warning](security.md#revocation-removal-and-reset) before using it.
Configuration reset is separate; see [Configuration](configuration.md#reset-configuration).
