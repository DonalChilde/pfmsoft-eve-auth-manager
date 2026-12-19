# Project Update

This plan updates Eve Auth Manager to latest standards while preserving a clean
boundary between reusable application services and the Typer CLI.

## Status

The initial baseline was 137 passing pytest tests. Repository-wide Ruff lint and
format checks already reported existing failures. The SQLite manager implements
most storage, refresh, revoke, and lookup operations.

Work started:

- Added the standalone `--application-directory` option with CLI-over-environment
  precedence and documented the current configuration.
- Fixed `authorize` so omitted CLI options no longer override JSON input.
- Replaced the two deprecated Whenever nanosecond calls and added a warning test.
- Moved name lookup to `util name-lookup` and extracted a public, typed
  `name_lookup.lookup_names` API. Results, including empty results, are JSON on
  stdout.
- Added explicit `util check` and `util vacuum` commands with Python operations
  for existing SQLite databases, without OAuth initialization.
- Added `EveAuthManager.authorize_character` and routed `characters add` through
  it. The service owns the SQLite manager context and uses a caller-provided
  authorization-code callback; the callback must verify OAuth state.
- Added `EveAuthManager.get_authorization_payload` and routed `authorize` through
  it, retaining the existing payload shape and JSON/CLI input precedence.
- Added credential add, get, list, remove, and authorized-character count service
  operations; routed the credential commands through the service. Removal still
  revokes associated character tokens.
- Added character get, list, refresh, and revoke service operations and routed
  the corresponding commands through the service. Fixed revocation after database
  closure and retained errors in quiet mode.
- Added a reusable destructive `reset_database` operation and routed `util reset`
  through it while retaining CLI confirmation.
- Renamed credential and character `display` commands to `list`, standardized CLI
  selector options and `authorize` JSON input fields to `credential_*`, and
  documented migration without aliases.
- Standardized character selectors to `--character-id` for add, list, and refresh,
  retaining all-character behavior when the optional selector is omitted.
- Added lazy package-level exports for public operations, models, and exceptions,
  and updated API examples to use the package namespace.
- Renamed credential selectors, model fields, authorization payload fields, and
  SQLite ID columns to `credential_*`. Existing databases are not migrated.
- Unified missing-credential selector validation across authorize and character
  commands; missing selectors now report usage errors even in quiet mode.
- Routed Rich credential and character list reports to stdout independently of
  quiet informational messages; documented sensitive fields in detailed reports.
- Standardized stream destinations: list commands accept `--to -` for stdout
  and reject existing files before fetching unless `--overwrite` is supplied.
- Routed character refresh and revoke result lists to stdout even in quiet mode,
  kept revoke confirmation on stderr, and clarified refresh can leave tokens unchanged.
- Report invalid credential and authorization input as visible usage errors
  without including supplied field values.
- Report interactive stdin, input read failures, and decoding failures as usage
  errors for credential add and authorize.
- Apply explicit authorize CLI overrides before validating corresponding JSON
  fields, while retaining validation of non-overridden inputs.
- Report missing credentials and characters during authorize on stderr, without
  writing a payload, including in quiet mode.
- Report token refresh and decode errors during authorize without exposing
  exception details or writing a payload, including in quiet mode.
- Report token refresh and decode errors during character refresh, warning of
  possible partial completion for all-character operations.
- Report token revocation failures during character revocation and credential
  removal, warning about uncertain remote and possible partial local effects.
- Report missing credentials during character authorization on stderr, including
  in quiet mode.
- Report token request and decode errors during character authorization without
  exposing exception details or storing a character.
- Report OAuth callback timeout and callback-server failures during character
  authorization without exposing exception details.
- Report missing credential and character lookup failures in character list,
  refresh, and revoke commands, including in quiet mode.
- Report missing credentials in credential list and removal, and missing
  characters during removal, including in quiet mode.
- Report expected reset failures and warn when the database may already have
  been deleted or partially recreated, including in quiet mode.
- Report ESI name-lookup HTTP and invalid-response errors on stderr without
  writing results, including in quiet mode.
- Report credential-add SQLite and database setup failures on stderr without
  exposing exception details.
- Send the application `USER_AGENT` on OAuth, JWKS, and ESI network requests.
- Renamed the internal credential and character `display` modules and helpers
  to canonical `list` names without retaining compatibility aliases.
- Added `eve-auth characters example` for a scoped ESI character attributes
  request using `esi-skills.read_skills.v1`.
- Validation: 501 tests pass with Whenever deprecation warnings treated as errors;
  the changed character-add source has no editor-reported errors. The
  pre-existing repository-wide Ruff lint and format failures remain.

The remaining CLI standardization, API review, and broader documentation update
are not yet implemented.

Initial API and command inventory:

- `settings.py`: settings resolution and directory initialization.
- `protocols.py` and `sqlite/manager.py`: credential and character persistence,
  token refresh/revocation, and access to HTTP/JWKS/OAuth metadata resources.
- `auth/`: PKCE, callback server, token exchange and validation helpers.
- `models.py`: credential, character, token, metadata, and payload models.
- `name_lookup.py`: typed ESI entity lookup independent of the CLI and database.
- `sqlite/maintenance.py`: database integrity checking, vacuum, and reset operations.
- `service.py`: high-level credential and character operations, authorization with
  an explicit caller callback, and access-token payload generation.
- CLI command groups: `credentials` (add/list/remove), `characters`
  (add/list/refresh/revoke), `util` (check/name-lookup/reset/vacuum);
  standalone commands `authorize` and `version`.

The downstream ecosystem is owned by the same project maintainers. This refactor
does not need backward-compatible aliases or shims. Prefer complete, consistent
breaking changes and coordinate them with the surrounding pfmsoft ecosystem
updates.

Key findings:

- The SQLite manager is the closest existing public API, but it requires context
  manager setup and exposes resource properties as well as domain operations.
- Character authorization and browser/callback handling are implemented in the
  public service and CLI respectively.
- The standalone CLI owns settings initialization. Embedded Typer applications
  must initialize and inject settings manually.
- Settings support `application_directory`, including the standalone option.
- Credential and character summary commands now use `list`.
- The README is inconsistent with the package name and requires Python `3.14`,
  while `pyproject.toml` requires Python `3.15`.
- API imports in the README use incorrect legacy module paths.
- Whenever `0.11` deprecates `timestamp_nanos()`; project calls now use
  `timestamp(unit="nanosecond")`. Search for deprecated APIs again after
  dependency updates; do not replace APIs solely based on similarity.

## Goals

- Make every maintained application feature available through a typed public
  Python API and the CLI.
- Keep Typer code responsible for input/output, prompting, browser launch,
  process exits, and formatting.
- Make application settings deterministic and usable in both standalone and
  embedded CLI modes.
- Standardize CLI command names, options, and output behavior without silently
  retaining ambiguous behavior.
- Remove known deprecated dependency usage.
- Update public API names and package exports for a coherent modern interface.
- Ensure documentation matches the implemented commands and package paths.

## Proposed Architecture

### 1. Public application service

Introduce a high-level public service that orchestrates credentials,
authorization, character state, refresh, revoke, and authorization payload
generation. It should be usable independently of Typer.

The service may be named `EveAuthManager` and wrap an `AuthManagerProtocol`
implementation. The initial implementation can wrap `SqliteAuthManager`, keeping
SQLite-specific behavior out of the public API.

Required public capabilities:

- Application settings and database initialization.
- Credential add, get, list, and remove operations.
- Character add/authorization, get, list, refresh, and revoke operations.
- ESI exact-name lookup for entities of any supported type, including
  characters, minerals, ships, stations, and other universe names.
- Authorization-payload generation.
- Database integrity checking and explicit vacuum/reclaim operations.
- Context-manager resource lifecycle.
- Typed domain exceptions and typed return values.

Browser opening, callback server timeout, CLI-only quiet mode, Rich rendering,
and command exit codes must remain outside the application service unless they
are provided as explicit service callbacks. The service should not print to
stdout or use `typer`.

### 2. Public package exports

Expose maintained types and constructors from the package namespace:

- `EveAuthManagerSettings`
- `get_settings`
- `SqliteAuthManager`
- `AuthManagerProtocol`
- public domain models
- public domain exceptions
- the high-level application service, when implemented

Keep `__init__.py` imports lightweight and avoid import cycles. Document the
canonical import path in the README. Internal modules should not be presented
as public package surfaces unless intentionally maintained.

### 3. Manager API cleanup

Review `AuthManagerProtocol` and `SqliteAuthManager` method names, parameter
names, defaults, return types, and exception behavior. Breaking changes are
allowed in this refactor.

Proposed cleanup:

- Replace shorthand public names such as `cred_id` and `cred_name` with
  `credential_id` and `credential_name` consistently.
- Prefer explicit keyword-only arguments for methods with optional selectors.
- Replace ambiguous mapping return values with typed result dataclasses when a
  stable result needs both identity and name.
- Keep not-found behavior consistent between single-item and collection
  operations.
- Remove obsolete public names and retain no compatibility shims or aliases.
- Review context-manager behavior and make initialization failures deterministic
  and documented.

These are proposed breaking changes. Exact names and return shapes must be
approved before implementation.

## Configuration Plan

### Application directory precedence

Use this precedence order:

1. The standalone CLI `--application-directory` option.
2. `EveAuthManagerSettingsPydantic.application_directory`, including environment
   variables and supported `.env` files.
3. The platform application directory returned by Typer.

Use `--application-directory` as the only application-directory option.

The option must be available before subcommands:

```bash
uv run eve-auth --application-directory /tmp/eve-auth credentials list
uv run eve-auth --application-directory /tmp/eve-auth characters add --character-id 123456789 --credential-name my-app
```

Document the environment variable using the actual prefix:

```bash
PFMSOFT_EVE_AUTH_MANAGER_APPLICATION_DIRECTORY=/tmp/eve-auth uv run eve-auth credentials list
```

Normalize `~` and relative paths, validate that an existing path is a directory,
and derive:

- `<application-directory>/eve_auth_manager.sqlite`
- `<application-directory>/logs`

The settings object should be created once and stored in the Typer context for
both standalone and embedded applications. Embedded applications should continue
to be able to supply settings explicitly.

### One-run environment example

Add a README example showing that a shell environment variable applies only to
the command invocation. Explain that the same settings are used by the standalone
CLI and that embedded apps must pass the setting explicitly or initialize the
Pydantic settings model.

## CLI Review Plan

Preserve existing command names where they are clear and widely used. Standardize
cross-command behavior with no backward-compatibility aliases or shims.

Proposed command surface:

- `credentials add`
- `credentials list`
- `credentials remove`
- `characters add`
- `characters list`
- `characters refresh`
- `characters revoke`
- `authorize`
- `util reset`
- `util vacuum`
- `util check`
- `util name-lookup`
- `version`

CLI standardization choices:

- Replace `credentials display` and `characters display` with `credentials list`
  and `characters list`.
- Keep `add`, `refresh`, `revoke`, `remove`, `reset`, and `version`
  names.
- Move exact-name ESI lookup from `characters search` to
  `util name-lookup --name <name>` because it may return any EVE entity type.
- Standardize credential selectors across commands:
  `--credential-id` and `--credential-name`.
- Replace every `cred-id` and `cred-name` public or CLI parameter name with
  `credential-id` and `credential-name`.
- Standardize `--character-id` consistently for character selectors.
- Use `--quiet` consistently for suppression and reserve stdout for machine
  readable output.
- Define one consistent behavior for singular and all-item operations.
- Improve error text for missing selectors and return an actual CLI usage error
  instead of raising an application-level exit for invalid arguments.
- Keep database maintenance explicit. Do not run `VACUUM` automatically at
  startup, shutdown, or after routine credential/character changes.

### Authorize input precedence

Fix argument-source precedence before standardizing options:

- Explicit CLI values take precedence over JSON input.
- JSON values apply only when the corresponding CLI option was not provided.
- Typer defaults must not silently override JSON values. Track whether an option
  was supplied or remove defaults that conflict with JSON source values.
- Validate the combined arguments once before opening the database or performing
  a refresh.
- Preserve `--to -` stdout behavior and always keep status messages on stderr.

## Whenever Plan

Replace deprecated APIs with the supported `0.11` forms:

- `timestamp_nanos()` -> `timestamp(unit="nanosecond")`
- `from_timestamp_nanos(value)` -> `from_timestamp(value, unit="nanosecond")`
- `timestamp_millis()` -> `timestamp(unit="millisecond")`
- `from_timestamp_millis(value)` -> `from_timestamp(value, unit="millisecond")`

Only these replacements should be made after confirming actual project usage.
Run tests and sample commands with warnings enabled. Add a test configuration or
targeted test command that treats `WheneverDeprecationWarning` as an error.
Re-run the search after dependency updates because deprecations can change across
minor package versions.

## Implementation Phases

### Phase 1: Baseline and API inventory

- Document all public modules and functions.
- Complete an API inventory of credentials, characters, OAuth, settings, and
  authorization payload operations.
- Catalog CLI commands, options, output formats, and exit behavior.
- Capture baseline test, lint, format, CLI-help, and warning output.
- Identify unrelated legacy documentation and remove it only after replacement
  documentation exists.

### Phase 2: Public application layer

- Add typed domain-service modules without Typer dependencies.
- Move browser/callback authorization logic behind service or callback interfaces.
- Make the service use `SqliteAuthManager` and the existing auth/token helpers.
- Add public exports and public-service tests.
- Keep low-level SQLite and OAuth modules usable but label them by architectural role.

### Phase 3: Settings and CLI routing

- Add the canonical top-level `--application-directory` option.
- Implement and test precedence among CLI, environment, `.env`, and platform
  default settings.
- Route every standalone CLI command through the public application layer.
- Preserve embedded CLI support and context settings.
- Fix authorize JSON/CLI precedence and machine-readable output behavior.

### Name Lookup Plan

Move entity name lookup out of the character command group because ESI's universe
IDs endpoint does not return character results exclusively.

- Add `eve-auth util name-lookup --name <exact-name>` for one or more exact,
  case-insensitive EVE entity names.
- Provide a public Python service method that accepts typed name inputs and
  returns the ESI result grouped by entity type.
- Keep output suitable for machines. Preserve JSON as the primary result format,
  with status messages on stderr.
- Do not classify this as character authorization or character-ID lookup.
- Test results for character names and non-character names such as minerals,
  ships, stations, and corporations where ESI fixtures are available.

### Maintenance Plan

SQLite maintenance should be optional and user-triggered.

- Add a public database maintenance capability for integrity checking and
  reclaiming unused pages.
- Add `eve-auth util vacuum` for explicit `VACUUM` execution.
- Add `eve-auth util check` for `PRAGMA integrity_check` or equivalent
  read-only validation. If implemented, report each integrity result clearly and
  return a failure exit code when validation fails.
- Keep `eve-auth util reset` as the destructive operation for deleting all
  application state.
- Do not schedule automatic maintenance. The database has low traffic and small
  expected cardinality, so startup/shutdown vacuum overhead is not justified.
- Document when vacuum is useful: after removing many credentials or characters,
  or when a user suspects disk-space growth. A reset recreates the database and
  does not require vacuum.
- Consider `PRAGMA optimize`/`ANALYZE` separately only if query plans or
  measured performance indicate a need. It is not an acceptance requirement for
  this refactor.

### Phase 4: CLI standardization

- Implement the approved canonical command and option names.
- Standardize credential and character terminology.
- Improve command help text and examples.
- Verify all command combinations through Typer test clients.

### Phase 5: API cleanup

- Implement approved protocol/model naming and result changes.
- Export a stable public API from the package namespace.
- Add migration notes for intentional breaking changes.
- Do not add compatibility aliases or shims.

### Phase 6: Dependency and documentation cleanup

- Replace known deprecated Whenever calls and test them with warnings enabled.
- Update Python, package-name, environment-variable, database-path, import, and
  coverage examples in the README.
- Add application-directory and public-API sections.
- Update PROJECT-OVERVIEW.md and any maintained development docs affected.
- Update the changelog's Unreleased section using the repository changelog tool.

## Testing Plan

For each behavior change, add focused Red/Green tests before implementation:

- Public API authorization flow with mocked browser/server/OAuth dependencies.
- Public credential and character operations.
- Settings from explicit argument, environment, `.env`, and platform default.
- Application-directory CLI precedence and path normalization.
- Invalid or missing application-directory paths.
- Canonical CLI command and option names.
- Authorize JSON/CLI precedence for every sourceable field.
- Authorized payload output to stdout and file.
- Character/credential not-found and error exit behavior.
- SQLite setup, refresh, revoke, and metadata behavior remain covered.
- Database vacuum and integrity-check behavior are covered with a test database.
- Vacuum leaves application state intact and does not run implicitly.
- ESI exact-name lookup returns typed, grouped results for character and
  non-character entity names.
- Whenever deprecation warnings are absent in maintained tests and CLI paths.

Run the smallest relevant test selection during implementation, then run:

- `uv run pytest`
- `uv run ruff check`
- `uv run ruff format --check`
- CLI help smoke checks for every command group

No package dependency changes should be made without the first installing or
removing package approval gate.

## Documentation Deliverables

Update maintained documentation, not prompt or proof-script records:

- README installation and requirements
- Configuration and environment-variable examples
- CLI command reference
- One-run application-directory example
- Public Python API example using the canonical namespace
- `util name-lookup` examples for characters and other EVE entity names
- Database maintenance commands and guidance
- Character authorization and payload examples
- Development/test/coverage commands
- PROJECT-OVERVIEW architecture and key-file updates
- Changelog Unreleased entries for user-visible behavior and breaking changes

## Acceptance Criteria

- Every maintained feature is callable from the public Python API and the CLI.
- No CLI module contains OAuth, refresh, revoke, storage, or other core
  application rules that are not intentionally delegated to a public service.
- `eve-auth --application-directory <path> ...` and the one-run environment
  variable both select the database and log directory for that invocation.
- Settings precedence is documented and tested.
- Canonical CLI names and option names are consistent, with no legacy aliases.
- JSON and CLI option precedence is deterministic.
- No project call to a known deprecated Whenever API remains.
- The README and project overview match Python, package, environment, database,
  CLI, and import names.
- Public API imports and examples work from the installed package.
- Tests, lint, format checks, and CLI help smoke checks pass.

## Approved Scope Decisions

The following scope decisions are approved:

1. The high-level public service will be named `EveAuthManager`.
2. Public credential parameters will use `credential_*`.
3. CLI credential options will use `--credential-id` and `--credential-name`.
4. `display` commands will be replaced by `list` commands.
5. No aliases or shims are required for public APIs or CLI names.
6. Breaking changes may be implemented immediately for this ecosystem update.
7. Coordination with downstream pfmsoft projects is required before release.
8. Entity exact-name lookup belongs under `util name-lookup`, not under
   `characters`, because ESI can return all supported universe entity types.
9. Character authorization is a single service operation with a caller-provided
   authorization-code callback.
10. `EveAuthManager` owns and closes its underlying SQLite manager resources.

The remaining implementation details should follow the architecture and phases
above unless repository evidence requires a documented correction.
