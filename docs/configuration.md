# Configuration

Eve Auth Manager stores configuration, its authorization database, and logs
under one application directory.

## Select the application directory

The directory is chosen in this order, highest priority first:

1. The top-level `--application-directory` option.
2. The `PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY` environment variable.
3. The same variable in `.env.dev`, then `.env`, in the working directory.
4. The platform-specific application data directory.

If the process environment does not set the variable, a declaration without
`=` in `.env.dev` masks its value in `.env` and selects the platform default.
This differs from an empty assignment (`VARIABLE=`), which resolves to the
current working directory.

Put the top-level option **before** the command:

```console
uv run eve-auth --application-directory /path/to/private/eve-auth version
```

Or set the environment variable for a command:

```console
PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY=/path/to/private/eve-auth \
  uv run eve-auth version
```

Replace the example path with a private directory. Protect the directory before
running commands that store secrets; see [Security and operations](security.md).

## Files and logging

| Path within the application directory | Purpose |
| --- | --- |
| `config.toml` | User-editable configuration. |
| `eve_auth_manager.sqlite` | Credentials, character tokens, and OAuth metadata. |
| `logs/` | Application logs. |

`config.toml` currently accepts `log_level`:

```toml
log_level = "INFO"
```

Valid uppercase levels are `DEBUG`, `INFO`, `WARNING`, `ERROR`, and
`CRITICAL`. The value sets the root logging threshold; individual file and
console handlers retain their own thresholds. Malformed TOML, unsupported
keys, and invalid values are reported rather than silently ignored.

Settings resolution itself does not create files or directories. Standalone
operational commands initialize the application directory, config, and logging
as needed; nested `--help` commands can also initialize them. `version` does
not. Python callers explicitly initialize the application; see
[Python API](api.md).

## Reset configuration

```console
uv run eve-auth util config reset
```

Confirm the prompt to replace `config.toml` with the default. An existing file
is backed up as a timestamped `config.<timestamp>.toml.bak` sibling, including
if its TOML is malformed. This does not reset the database or tokens.
`--force` skips confirmation. Protect backups as you would the original.
