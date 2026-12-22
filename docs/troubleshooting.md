# Troubleshooting

Use a command's `--help` to check its options, and consult
[Configuration](configuration.md) for application-directory selection.
Errors are reported on stderr; `--quiet` does not suppress errors.

## Credential or character not found

List stored credentials with `eve-auth credentials list`, then use the
intended `--credential-name` or `--credential-id`. If both are supplied, the
ID takes precedence. Check that you are using the same application directory
as when you added the credential. For characters, check the numeric character
ID and selected credential. Detailed reports contain secrets; protect them.

## Authorization callback fails or times out

Confirm the selected ESI application's callback URL matches its registration
and is reachable by the browser running the EVE SSO flow. The CLI binds a
local HTTP listener to the callback host and port: check that the host is
local, the port is available, and no firewall blocks the callback. Use
`--timeout` for a longer wait, or `--no-browser-auto-open` to open the
printed authorization URL manually. Choose the character matching
`--character-id` when signing in.

## Token refresh or revocation fails

Check connectivity to EVE SSO and the selected credential and character. A
refresh may fail if separate processes use the same rotating refresh token at
once; see [refresh coordination](security.md#coordinate-token-refreshes).
Bulk refresh and revocation may partially succeed. A failed revocation request
may also have taken effect remotely. A failed refresh may have rotated the
remote refresh token before the replacement was stored locally, leaving the
stored token unusable. Inspect remaining authorizations before retrying.

If reauthorization is necessary, replace the example values and list the
characters for the selected credential:

```console
CREDENTIAL_NAME="replace-with-credential-name"
CHARACTER_ID=123456789
eve-auth characters list --credential-name "$CREDENTIAL_NAME"
```

`characters add` leaves an existing authorization unchanged. If the character
is still listed, revoke that specific authorization:

```console
eve-auth characters revoke \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID"
```

The command asks for confirmation and requests remote revocation. After it
succeeds, authorize the same character again:

```console
eve-auth characters add \
  --credential-name "$CREDENTIAL_NAME" --character-id "$CHARACTER_ID"
```

If the character is no longer listed, use `characters add` directly. If
revocation fails, inspect the state before retrying; the remote request may
already have taken effect. Do not reset the entire database as a routine
shortcut.

## Invalid configuration

Check `<application-directory>/config.toml` for valid TOML and a supported
uppercase `log_level`; unknown keys are rejected. If the file cannot be
repaired, `eve-auth util config reset` backs it up and restores the default
without changing the database. See [Configuration](configuration.md).

## Database checks and reset

`eve-auth util check` requires an existing database and reports `ok` for a
successful SQLite integrity check. `eve-auth util vacuum` also requires an
existing database, can need extra disk space, and can fail if it is busy.
Neither command checks that ESI authorization still works.

Do not use database reset as a routine repair: it deletes local credentials and
character authorizations without remote revocation, and recreation may fail
after deletion. See [Revocation, removal, and reset](security.md#revocation-removal-and-reset).

## Contributing to documentation

In an existing project environment with development dependencies installed:

```console
uv run --no-sync zensical serve
uv run --no-sync zensical build --clean --strict
```

The preview server is for local development, not production hosting. Review
rendered pages, links, and examples, and check the
[contributor workflow](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/blob/main/dev/docs/workflow.md)
before proposing changes.
