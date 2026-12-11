# Plan: Settings lifecycle and host identity

**Status:** Implemented.

## Confirmed planning constraints

- The TOML file is `<application-directory>/config.toml`.
- The project currently has no user-configurable settings suitable for TOML.
  Add extension-point functions for creating defaults, reading TOML, and
  merging validated TOML values with the settings object without inventing
  configuration options now.
- Normal initialization must leave an existing `config.toml` unchanged.
  Explicit reset/replacement must create a timestamped backup before writing
  a new default file.

## Scope

Plan the related work in [issue 17](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/issues/17)
and [issue 18](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/issues/18).
Both affect settings and initialization boundaries. This document records the
approved decisions and implementation sequence.

## Behavior and implementation status

- [`settings.py`](../../src/pfmsoft/eve_auth_manager/settings.py) resolves
  application-directory settings without side effects. `initialize_config()`
  only creates the config file; `initialize_app()` creates application/log
  directories and calls config initialization.
- Settings currently come from an explicit application-directory argument,
  environment variables, `.env.dev`/`.env` files, and platform defaults. The
  README documents CLI override, environment, dotenv, then default precedence.
- The standalone CLI callback in
  [`main_typer.py`](../../src/pfmsoft/eve_auth_manager/cli/main_typer.py)
  resolves settings and configures logging before dispatching commands.
- Opening `EveAuthManager` opens SQLite and HTTP/JWKS resources. SQLite
  initialization and OAuth metadata loading happen in the manager context.
- The User-Agent builder formats Eve Auth's identity with its package name,
  version, and project URL. The SQLite manager, OAuth helpers, `name_lookup`,
  and the service's character-attributes request use the resulting value.
- The existing reset command and
  [`maintenance.py`](../../src/pfmsoft/eve_auth_manager/sqlite/maintenance.py)
  reset the auth database, not configuration.

## Implementation sequence

### 1. Agree on shared API and configuration conventions

Before implementation, approve:

- **Approved:** Precedence when TOML is added. Final direction: explicit CLI/parent
  selection, environment variables, `.env.dev`, `.env`, TOML, then defaults,
  preserving the current documented ordering where it exists.
- **Approved:** Runtime host identities are passed as a chain of typed mappings,
  rather than persisted in Eve Auth configuration. The primary application
  requires product name, version, and contact.
- **Approved:** Config reset API and CLI command. Final direction: a config-only API plus a clearly separate
  `util config reset` command with confirmation and a force option.
- **Approved:** Standalone and embedded initialization lifecycle. The standalone
  CLI calls `get_settings()` to create a usable settings object, may use it for
  settings-only inspection, and explicitly calls initialization before
  operational use. The resolved settings object is passed through Typer context.
  Third-party APIs and CLIs are responsible for calling `get_settings()` and
  initialization explicitly before use.

The approved behavioral choices above are implemented; the interface names
below document the public API added for them.

### 2. Public interface inventory

The behavior and lifecycle decisions above are approved and implemented; the
public API includes:

- Keep `get_settings(application_directory: Path | None = None, *,
  load_config: bool = True)` as the side-effect-free settings resolver.
  `load_config=False` supports recovery operations that must proceed when the
  existing TOML is malformed.
- Add `get_config_path(settings) -> Path`,
  `read_config_file(path) -> Mapping[str, object]`, and
  `merge_config_settings(settings, values) -> EveAuthManagerSettings` as config
  path, parsing, and pure-merge helpers.
- Add `initialize_config(settings)` to create the default config without
  overwriting an existing file or creating application directories.
- Add `initialize_app(settings)` to create application/log directories and
  call `initialize_config(settings)`.
- Add `reset_config(settings)` as the config-only Python reset API. The CLI
  command is `eve-auth util config reset`; confirmation and `--force` are
  handled by the CLI before calling the reset operation.
- Add a public `HostIdentity` TypedDict with required `product_name` and
  optional `version` and `contact` fields. `build_user_agent` accepts an
  optional sequence of identities; its first entry requires all three fields.
- Accept an optional host identity chain at the runtime request entry points,
  `EveAuthManager`, `SqliteAuthManager`, and `lookup_names`, and propagate the
  composed User-Agent through the SQLite manager and OAuth helpers.
- Export the supported public types and functions from the package-level API
  in `pfmsoft.eve_auth_manager.__init__`.

### 3. Implement issue 18: separate resolving, initializing, and starting

1. Add a config-path helper resolving to
   `<application-directory>/config.toml`.
2. Add a `read_config_file`-style helper using the standard TOML reader. It
   should return an empty mapping when the file is absent, validate parsed
   content against declared settings, and report malformed or inaccessible
   files explicitly. The initial template may contain comments but no
   invented settings.
3. Add a pure `merge_config_settings`-style helper that returns a newly
   validated settings object with declared TOML values merged at the agreed
   precedence. Until TOML settings are introduced, merging must preserve the
   current settings unchanged. Unknown keys should fail explicitly rather than
   silently appearing to configure the application.
4. Add `initialize_config(settings)` to create the default TOML file only when
   it is absent, using exclusive creation so it cannot overwrite an existing
   or concurrently created file. It must not create application directories.
   Add `initialize_app(settings)` to create the application/log directories
   and then call `initialize_config(settings)`.
5. Keep default-file replacement separate from normal initialization. An
   explicit reset/replacement must make a timestamped, non-overwriting backup
   of an existing `config.toml` before writing the default template. If backup
   creation fails, leave the original file unchanged.
6. Make `get_settings()` a side-effect-free resolver: load and validate
   settings, normalize the selected application directory, and calculate
   paths without creating directories, files, or a database.
7. Keep service/storage startup separate. An embedding parent should be able
   to resolve settings, call `initialize_app()` for normal setup or
   `initialize_config()` when it owns directory setup, and then start Eve
   Auth-owned storage through the service lifecycle. Preserve the existing
   database-path API where practical.
8. Add a config-only reset operation. It must handle malformed source config,
   ask for confirmation unless forced, create the backup before replacement,
   and leave the database, credentials, caches, logs, and unrelated
   application state untouched.
9. Update standalone CLI initialization so any filesystem changes are
   explicit rather than an accidental effect of resolving settings.

### 4. Implement issue 17: compose and propagate request identity

1. Keep Eve Auth's product name, version, and project URL in every generated
   User-Agent. Preserve the current default identity for standalone use.
2. Add an optional typed host identity chain and a single User-Agent builder.
   Validate all supplied values as safe HTTP header content and reject invalid
   values before any request. Do not include tokens or other secrets.
3. Thread the built value through every outbound path:
   [`sqlite/manager.py`](../../src/pfmsoft/eve_auth_manager/sqlite/manager.py),
   [`auth/oauth_tokens.py`](../../src/pfmsoft/eve_auth_manager/auth/oauth_tokens.py),
   [`name_lookup.py`](../../src/pfmsoft/eve_auth_manager/name_lookup.py), and
   [`service.py`](../../src/pfmsoft/eve_auth_manager/service.py). Keep
   host-provided attribution additive; it must not replace Eve Auth's
   identity.

### 5. Tests and documentation

- Expand [`test_settings.py`](../../tests/pfmsoft/eve_auth_manager/test_settings.py)
  for absent/valid/invalid TOML, precedence, no side effects, explicit
  initialization, parent-selected directories, and initialization failures.
- Extend
  [`test_cli_main_typer.py`](../../tests/pfmsoft/eve_auth_manager/test_cli_main_typer.py)
  for deliberate standalone initialization and resolution-only behavior.
- Extend
  [`test_cli_util_reset.py`](../../tests/pfmsoft/eve_auth_manager/test_cli_util_reset.py)
  and add focused config-reset tests for confirmation, backup naming/collisions,
  malformed config, backup failure, and unchanged database state.
- Add User-Agent tests for the standalone default, host augmentation,
  propagation through all outbound paths, invalid header values before network
  I/O, and secret-free failures.
- Update the configuration and embedding guidance in
  [`README.md`](../../README.md), then record user-facing changes in
  `CHANGELOG.md`.

No new dependency is expected unless the existing settings stack cannot provide
the selected TOML source behavior.

## Acceptance criteria

- Resolving settings with no config file causes no filesystem or database side
  effects.
- Explicit initialization creates a default config without replacing an
  existing one, including during a creation race.
- The parent can select an application directory and delegate config and
  storage initialization to Eve Auth.
- The default file is `<application-directory>/config.toml`; its creation,
  parsing, and merge helpers remain useful extension points before any
  TOML-configurable settings are introduced.
- Config reset creates a safe backup before replacement and never modifies
  credentials, the database, caches, or unrelated files.
- Every outbound request includes Eve Auth's identity and optionally the
  validated host identity; invalid values fail before network I/O.
- Tests and docs describe the chosen precedence, lifecycle, reset behavior, and
  host identity API.

## Verification

Run focused settings, CLI lifecycle, reset, and outbound-request tests first,
then the full suite, Ruff checks, and formatting checks. Do not install packages
unless a dependency manifest is changed and the user approves that change.
