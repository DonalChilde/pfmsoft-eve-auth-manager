# PROJECT-OVERVIEW.md

## Project Overview

Eve Auth Manager is a Python CLI and API package for managing EVE Online ESI
OAuth authorization state. It acquires EVE SSO tokens with PKCE, validates
access-token JWTs, stores ESI application credentials and authorized characters
locally, refreshes and revokes tokens, and emits a public
`AuthorizedDict` payload for authenticated ESI requests.

The package is both a standalone application and an embeddable Typer command
tree. Its SQLite-backed `SqliteAuthManager` implementation can also be used
directly from Python.

## Repository URL

https://github.com/DonalChilde/pfmsoft-eve-auth-manager

## Architecture and Key Files

- `src/pfmsoft/eve_auth_manager/`: Main Python package.
- `src/pfmsoft/eve_auth_manager/__init__.py`: Lazy package-level exports for
  the public service, settings, models, exceptions, and utilities.
- `src/pfmsoft/eve_auth_manager/models.py`: Typed dataclass and `TypedDict`
  models for credentials, OAuth tokens, authorized characters, metadata, and
  public authorization payloads.
- `src/pfmsoft/eve_auth_manager/protocols.py`: `AuthManagerProtocol` and
  domain-specific not-found exceptions that define the auth-manager contract.
- `src/pfmsoft/eve_auth_manager/service.py`: High-level credential and character
  management, authorization with a caller-provided callback, and access-token
  payload generation.
- `src/pfmsoft/eve_auth_manager/sqlite/manager.py`: `SqliteAuthManager`
  implementation. It owns the SQLite connection and HTTP/JWKS resources,
  caches OAuth discovery metadata, and implements credential, character,
  refresh, revoke, and lookup operations.
- `src/pfmsoft/eve_auth_manager/sqlite/query_helpers.py`: SQL serialization
  and deserialization helpers for credentials, character tokens, and OAuth
  metadata.
- `src/pfmsoft/eve_auth_manager/sqlite/maintenance.py`: Explicit integrity and
  vacuum operations without OAuth setup, plus destructive database reset and
  reinitialization through the SQLite manager.
- `src/pfmsoft/eve_auth_manager/sqlite/table_definitions.sql`: Packaged SQLite
  schema for credentials, authorized characters, and singleton OAuth metadata.
- `src/pfmsoft/eve_auth_manager/auth/`: EVE SSO helpers for PKCE code
  challenges, authorization-code callbacks, secure random values, token
  exchange/refresh/revoke operations, and JWT validation.
- `src/pfmsoft/eve_auth_manager/name_lookup.py`: Public exact-name ESI universe
  entity lookup with validated, typed results grouped by entity category.
  The CLI reports HTTP and invalid-response errors on stderr.
- `src/pfmsoft/eve_auth_manager/settings.py`: Side-effect-free environment and
  application-directory settings resolution, TOML helpers, config-only
  initialization, packaged default configuration, app initialization, and
  config reset. The user config is `<application-directory>/config.toml`, with
  `log_level` controlling the root logging threshold; the database is
  `<application-directory>/eve_auth_manager.sqlite`, and logs are in
  `<application-directory>/logs`.
- `src/pfmsoft/eve_auth_manager/cli/main_typer.py`: Standalone `eve-auth`
  entry point; resolves settings, explicitly initializes the app and
  logging for operational commands, and mounts the command groups.
- `src/pfmsoft/eve_auth_manager/cli/`: Typer command implementation.
  `authorize` emits JSON and reports token refresh/decode failures;
  `credentials` manages ESI app credentials;
  `characters` authorizes, lists, refreshes, and revokes characters,
  reporting token request, refresh, decode, and revocation failures and possible
  partial refreshes or revocations;
  `util` provides entity name lookup and maintenance commands.
- `tests/pfmsoft/eve_auth_manager/`: Maintained pytest suite mirroring the
  package structure. External HTTP and browser interactions are mocked.
- `pyproject.toml`: Authoritative package metadata, Python constraint,
  dependencies, test configuration, lint configuration, and CLI entry point.

## Key Dependencies

- Python 3.15 or newer.
- Typer and Rich for the CLI.
- `msgspec` for runtime validation, JSON handling, and strict OAuth/JWT models.
- `python-dotenv` for application-directory environment and dotenv resolution.
- `httpx2` for OAuth and ESI HTTP requests.
- The User-Agent builder formats Eve Auth's identity and an optional runtime
  chain of `HostIdentity` dictionaries for host/dependency attribution.
- PyJWT for access-token validation and PyJWK signing-key lookup.
- `cryptography` for OAuth security operations.
- Local HTTP, SQLite, JSON, file-output, and Markdown helpers.
- `whenever` for timestamp and duration handling.
- `uv` for environment and dependency management.
- pytest and pytest-cov for tests; Ruff for linting and formatting.

## Project-Specific Commands

- Create/update the project environment and dependencies: `uv sync`
- Run the CLI: `uv run eve-auth --help`
- Show CLI version: `uv run eve-auth version`
- Add credentials: `uv run eve-auth credentials add --from <json-file>`
- Add a character: `uv run eve-auth characters add --character-id <id> --credential-name <name>`
- Call the character attributes example with a credential authorized for
  `esi-skills.read_skills.v1`: `uv run eve-auth characters example --character-id <id> --credential-name <name>`
- Emit an authorization payload:
  `uv run eve-auth authorize --credential-name <name> --character-id <id> --indent 2`
- Check or vacuum the existing database: `uv run eve-auth util check` or
  `uv run eve-auth util vacuum`
- Run tests: `uv run pytest`
- Run targeted tests:
  `uv run pytest tests/pfmsoft/eve_auth_manager/test_sqlite_manager.py`
- Lint: `uv run ruff check`
- Check formatting: `uv run ruff format --check`
- Format Python: `uv run ruff format`
