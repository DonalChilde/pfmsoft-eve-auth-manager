# Changelog

<!-- markdownlint-disable MD024 -->
<!-- Release Instructions
    - Change `Unreleased` to the release tag version.
    - Change the formerly unreleased compare address to the values for `compare/_PREVIOUS_TAG_..._RELEASE_TAG_`.
    - Copy and paste insert the release template to be the first changelog entry.
    - Update the _PREVIOUS_TAG_ value for the new Unreleased entry.
-->

<!-- changelog-begin -->

## [Unreleased](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/compare/v0.5.3...dev) _RELEASE_DATE_ISO_

### Whats Changed in UNRELEASED

_Overview of the changes_

### Added

### Changed

### Deprecated

### Removed

### Fixed

### Security

## [v0.5.3](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/compare/v0.5.2...v0.5.3) 2026-12-22

### Whats Changed in v0.5.3

Disables automatic TestPyPI publishing while retaining production PyPI releases.

### Added

### Changed

- Stop publishing to TestPyPI automatically on pushes to `main`.

### Deprecated

### Removed

### Fixed

### Security

## [v0.5.2](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/compare/v0.5.1...v0.5.2) 2026-12-22

### Whats Changed in v0.5.2

Adds task-oriented documentation for the CLI and Python API, and clarifies
application behavior, security, and operational guidance.

### Added

- Add documentation for getting started, CLI commands, the Python API,
  configuration, security, and troubleshooting.

### Changed

- Clarify CLI help and API docstrings, including authorization, token failures,
  revocation, and security-sensitive output.
- Streamline the README and link to the documentation guides.

### Deprecated

### Removed

### Fixed

- Make exported settings helpers and host identity types visible to Python
  type checkers.
- Reject a character whose credential ID differs from the credential passed to
  `SqliteAuthManager.add_character`, without modifying stored authorizations.

### Security

## [v0.5.1](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/compare/v0.5.0...v0.5.1) 2026-12-21

### Whats Changed in v0.5.1

Adds a settings-driven public factory for creating the Eve Auth service from
resolved application settings.

### Added

- Add `create_eve_auth_manager(settings, *, host_identity=None)` for creating
  the public Eve Auth service from a resolved settings snapshot without
  repeating database-path mapping in embedding applications.

### Changed

### Deprecated

### Removed

### Fixed

### Security

## [v0.5.0](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/compare/v0.4.6...v0.5.0) 2026-12-19

### Whats Changed in v0.5.0

Modernizes the public Python and CLI APIs, standardizes credential and character
selectors and command names, adds explicit SQLite maintenance and configuration
lifecycle operations, supports runtime host attribution for outbound requests,
reports expected authorization and storage failures without exposing details,
and supports coordinated forced token refreshes.

### Added

- Add `--application-directory` to select the database and log directory for a
  standalone CLI invocation.
- Add `lookup_names` for programmatic EVE entity name lookup.
- Add `util check` and `util vacuum`, with matching Python functions, for
  explicit SQLite integrity checks and space reclamation.
- Add `EveAuthManager.authorize_character` for programmatic authorization using
  a caller-provided authorization-code callback.
- Add `EveAuthManager.get_authorization_payload` to obtain a current access-token
  payload from Python.
- Accept `min_seconds=-1` in managed authorization operations to force a token
  refresh, coordinating overlapping refreshes and protecting newer stored tokens.
- Add `EveAuthManager` operations for adding, retrieving, listing, and removing
  credentials, and counting their authorized characters.
- Add `EveAuthManager` operations to retrieve, list, refresh, and revoke
  character authorizations.
- Add `reset_database` for programmatic deletion and recreation of the auth
  database.
- Expose the service, settings, managers, domain types and exceptions, lookup,
  and maintenance operations from the `pfmsoft.eve_auth_manager` namespace.
- Add `eve-auth characters example` to refresh an authorized character and fetch
  its ESI character attributes JSON.
- Add `get_config_path`, `read_config_file`, `merge_config_settings`,
  `initialize_config`, `initialize_app`, and `reset_config` for explicit
  TOML configuration and application lifecycle management, plus
  `eve-auth util config reset` with backup and confirmation.
- Add the reusable `HostIdentity` and `build_user_agent` snippet so applications
  can validate and format application and dependency User-Agent chains.
- Add reusable TOML config loading, initialization, backup, atomic replacement,
  and reset operations in `pfmsoft.eve_auth_manager.snippets.toml_config`.

### Changed

- Add `msgspec` as the foundation for validation and serialization migration.
- Use `msgspec` and `python-dotenv` for configuration, CLI input/output, and
  API response validation instead of direct Pydantic usage.
- Add a packaged `default_config.toml` and configurable root `log_level`.
- Move the application-specific `EVE_AUTH_IDENTITY` and `USER_AGENT` constants
  to `pfmsoft.eve_auth_manager.settings`.
- Use the reusable User-Agent snippet for formatting and validation, including
  strict HTTP-token checks for product names and versions.
- Use the reusable TOML lifecycle snippet for Eve Auth configuration operations.
  Backups use the `config.<timestamp>.toml.bak` naming convention.
- Make `get_settings()` side-effect-free. `initialize_config()` only creates
  the config file, while `initialize_app()` creates application/log directories
  and initializes config. Standalone operational commands initialize the app;
  `eve-auth version` can inspect settings without creating files.
- Define TOML settings to follow CLI/parent selection, environment variables,
  `.env.dev`, and `.env`, before defaults. No TOML-configurable settings are
  declared yet; unsupported keys and malformed config are reported explicitly.
- Replace `credentials display` and `characters display` with `list`, and
  replace `--cred-id`/`--cred-name` with `--credential-id`/`--credential-name`.
  The `authorize --from` JSON selectors are now `credential_id` and
  `credential_name`. No aliases are provided.
- Rename Python selector parameters to `credential_id`/`credential_name`, and
  model fields, authorization output, and SQLite ID columns to `credential_id`.
  Existing databases are not migrated and must be replaced or recreated.
- Replace positional character IDs in `characters add`, `list`, and `refresh`
  with `--character-id`; the option remains optional for list and refresh.
- Replace `characters search` with `util name-lookup` for exact-name EVE entity
  lookups. Results are emitted as JSON on stdout, including empty results; the
  redundant `--plain` option was removed.

### Deprecated

### Removed

- Remove the `pfmsoft-eve-snippets` dependency in favor of local HTTP,
  SQLite, JSON, file-output, and Markdown helpers.
- Remove direct dependencies on `pydantic` and `pydantic-settings`.
- Remove the obsolete environment settings wrapper and unused `pyyaml`
  dependency.
- Remove the obsolete `EveAuthManagerSettingsPydantic` compatibility name.
- Remove the `pfmsoft.eve_auth_manager.user_agent` module. Import
  `HostIdentity` and `build_user_agent` from the package or reusable snippet,
  and `EVE_AUTH_IDENTITY` and `USER_AGENT` from settings.

### Fixed

- Validate OAuth token responses and decoded JWT claims with `msgspec`, mapping
  malformed successful responses to the existing domain exceptions.
- Preserve `authorize` JSON values when corresponding CLI options are omitted,
  and apply explicit CLI overrides before validating their JSON fields.
- Keep authorization URLs and timeout errors visible when `characters add` uses
  quiet mode.
- Reject an existing `authorize --to` destination before refreshing a token
  unless `--overwrite` is supplied.
- Keep the database open while `characters revoke` revokes tokens, and show
  character selector errors even in quiet mode.
- Report missing credential selectors for character commands as usage errors
  (exit status 2), including in quiet mode.
- Write Rich `credentials list` and `characters list` reports to stdout, and
  retain them when `--quiet` is used.
- Treat `--to -` as stdout for both list commands, and reject existing report
  files before fetching data unless `--overwrite` is supplied.
- Write character refresh and revoke result lists to stdout even in quiet mode,
  and show revoke confirmation prompts on stderr. Refresh results are labeled
  as processed because tokens may not need refreshing.
- Report invalid credential and authorization JSON and missing authorization
  arguments as usage errors, without displaying supplied field values.
- Report interactive stdin and unreadable or undecodable input as usage errors
  for `credentials add` and `authorize`, including in quiet mode.
- Report missing credentials and characters from `authorize` on stderr, even
  in quiet mode, without writing an authorization payload.
- Report `authorize` token refresh and decode failures on stderr without
  exposing exception details or writing a payload.
- Report `characters refresh` token refresh and decode failures without exposing
  exception details; warn that an all-character refresh may be partially complete.
- Report token revocation failures from `characters revoke` and
  `credentials remove` without exception details, warning of possible remote
  revocation and partial local removal.
- Report a missing credential from `characters add` on stderr, even in quiet mode.
- Report `characters add` token request and decode failures on stderr without
  exposing exception details there or storing a character.
- Report `characters add` OAuth callback timeout, malformed callback, and
  callback-server failures without exception details.
- Report missing credentials and characters from `characters list`, `refresh`,
  and `revoke` on stderr, even in quiet mode.
- Report missing credentials from `credentials list` and `remove`, and missing
  characters during removal, on stderr even in quiet mode.
- Report reset filesystem, SQLite, and EVE SSO errors on stderr, warning that
  the database may have already been deleted or partially recreated.
- Report `credentials add` SQLite and database setup failures on stderr without
  exception details.
- Identify OAuth, JWKS, and ESI network requests with the application
  `USER_AGENT` value.
- Report ESI request and invalid-response errors from `util name-lookup` on
  stderr, even in quiet mode, without writing results.

### Security

## 0.0.0 - _PROJECT_START_DATE_ISO_

### Whats Changed in 0.0.0

This is the start of something....

### Added

- Project Start

<https://keepachangelog.com/en/1.1.0/>

<!-- changelog-end -->
