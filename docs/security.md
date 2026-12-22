# Security and operations

Eve Auth Manager stores credentials and tokens locally so applications can
reuse authorizations. You are responsible for protecting those secrets and
coordinating processes that use them.

## Protect the database and output

The SQLite database is an **unencrypted plaintext secret store**. It contains
ESI client credentials, access tokens, and refresh tokens. Eve Auth Manager
does not encrypt it or change permissions on caller-owned directories and
existing files.

Restrict the application directory to the intended OS user or service
account. For a private POSIX installation, a typical choice is:

```console
chmod 700 /path/to/private/eve-auth
chmod 600 /path/to/private/eve-auth/eve_auth_manager.sqlite
```

Use your actual paths; apply equivalent owner or service-account ACLs on
other platforms. Review permissions before first use and after copying,
moving, or restoring the database. Processes sharing it need suitable access.

Backups, temporary copies, command output, and shell history can also expose
secrets. Detailed credential reports include the client secret; detailed
character reports include access and refresh tokens. Authorization JSON
includes an access token. Protect files and terminals used to handle them.
Deleting database pages or report files is not secure erasure.

## Failed authorization

A token can be issued before validation, identity checks, or local storage
fail. The authorization may remain active remotely without a local record,
and Eve Auth does not revoke the newly issued token on those failures. Check
the EVE account's authorized applications and revoke unwanted access there if
available; local revocation cannot target an authorization that was not stored.

## Coordinate token refreshes

Refresh coordination is supported within a **single Python process**:
overlapping threads share per-character locks. SQLite coordinates persisted
writes, but cannot prevent separate processes from simultaneously submitting
the same rotating refresh token before either stores the replacement.

Do not let multiple processes refresh the same character concurrently.
Externally serialize operations that may refresh the token, including bulk
refresh, forced refresh, and authorization payload generation. This applies to
standalone CLI processes and embedded `EveAuthManager` or
`SqliteAuthManager` instances sharing a database.

A failed refresh can also leave local and remote state out of sync. The
provider may rotate the refresh token before a response, validation, or local
storage failure prevents the replacement from being saved. The stored token
may then be unusable; see [Troubleshooting](troubleshooting.md#token-refresh-or-revocation-fails).

## Revocation, removal, and reset

Revoking authorizations requests remote refresh-token revocation and removes
the local authorization after a successful response. A successful response
does not guarantee that later refresh attempts will fail. Removing a
credential also revokes its associated authorizations. These operations can
partially succeed: after a failure, some authorizations may already be revoked
and removed locally, and a failed request may have revoked a token remotely.
Inspect the remaining state before retrying.

Database reset is different: it deletes all locally stored credentials and
authorizations **without remotely revoking tokens**, then recreates the
database. Close other connections first; revoke remotely beforehand if
necessary. Reinitialization may contact EVE SSO and fail after deletion.
Neither reset nor vacuum is a secure-erasure guarantee.

See the [CLI guide](cli.md) for command details and confirmation behavior.
