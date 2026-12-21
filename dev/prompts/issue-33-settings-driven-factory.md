# Plan: Add a settings-driven Eve Auth manager factory

**Status:** Implemented.

**Issue:** [#33](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/issues/33)

## Problem

Eve Auth currently exposes `get_settings()`, `initialize_app()`, and
`EveAuthManager`, but embedding applications must manually translate settings
fields into the service constructor. The database-path mapping currently lives
at each call site, so it can drift as service configuration expands.

The settings lifecycle and direct SQLite/service constructors must remain
separate:

- `get_settings()` resolves and validates settings without filesystem or
  database side effects.
- `initialize_app(settings)` performs explicit application setup and returns a
  reloaded settings snapshot.
- `EveAuthManager(database_path, *, host_identity=...)` remains available for
  direct construction and advanced callers.
- Context entry remains responsible for opening SQLite and OAuth/HTTP resources.

## Approved design

Add a synchronous settings-driven factory:

```python
settings = get_settings()
settings = initialize_app(settings)

with create_eve_auth_manager(settings, host_identity=host_identity) as manager:
    ...
```

The public implementation belongs in
[`service.py`](../../src/pfmsoft/eve_auth_manager/service.py):

```python
def create_eve_auth_manager(
    settings: EveAuthManagerSettings,
    *,
    host_identity: Sequence[HostIdentity] | None = None,
) -> EveAuthManager: ...
```

The factory must:

- Accept only a resolved `EveAuthManagerSettings` snapshot.
- Map service configuration through one centralized function instead of at
  README or CLI call sites.
- Pass `settings.authorization_database_path` to `EveAuthManager`.
- Preserve optional `host_identity` forwarding and the existing empty-chain
  validation behavior.
- Not call `get_settings()` or `initialize_app()`.
- Not open or initialize SQLite merely by constructing the service.
- Return an ordinary `EveAuthManager`, preserving its context-manager ownership
  and close behavior.
- Preserve direct `EveAuthManager(...)` construction unchanged.
- Leave missing/invalid storage failures until context entry, matching direct
  construction and avoiding new eager filesystem or database checks.

The settings snapshot may gain service-relevant fields in the future. Keep the
mapping in `create_eve_auth_manager()` so future fields are consumed there once
instead of by every embedding or CLI call site.

## Implementation sequence

### 1. Add the factory

1. Import `EveAuthManagerSettings` and `HostIdentity` in
   [`service.py`](../../src/pfmsoft/eve_auth_manager/service.py), while keeping
   the existing direct constructor as the implementation used by the factory.
2. Define `create_eve_auth_manager()` near `EveAuthManager`.
3. Pass `settings.authorization_database_path` to `EveAuthManager`.
4. Forward `host_identity` only in the same form currently accepted by
   `EveAuthManager`; do not copy, persist, or add it to settings.
5. Add an accurate Google-style docstring documenting that settings resolution
   and initialization are caller responsibilities.

Do not modify settings resolution or `initialize_app()` as part of this issue.
Do not add eager path validation or SQLite setup to the factory.

### 2. Export the public API

Update
[`__init__.py`](../../src/pfmsoft/eve_auth_manager/__init__.py):

- Add `create_eve_auth_manager` to the `TYPE_CHECKING` service import.
- Add it to the `"service"` lazy-export module mapping.
- Add it to `__all__`.
- Verify lazy package import behavior remains unchanged and canonical package
  imports resolve to the implementation in `service.py`.

Keep direct `EveAuthManager`, settings, and SQLite exports unchanged.

### 3. Add focused tests

Add Red/Green coverage in
[`test_service.py`](../../tests/pfmsoft/eve_auth_manager/test_service.py):

- Construct a settings snapshot containing a custom
  `authorization_database_path`, call the factory, and verify the returned
  object forwards that path to `EveAuthManager`/`SqliteAuthManager`.
- Verify a host identity chain is forwarded unchanged.
- Verify an explicit empty host identity chain still raises at construction
  with the existing "primary application" behavior.
- Verify factory construction creates no database file or application
  directory.
- Verify context entry and exit still delegate to the underlying SQLite
  manager, using mocked resources where appropriate.
- Verify direct `EveAuthManager(path)` construction remains supported.
- Verify missing or invalid authorization storage fails at context entry rather
  than at factory construction. Reuse existing SQLite setup semantics; do not
  introduce a second storage error type or lifecycle.

Extend
[`test_public_api.py`](../../tests/pfmsoft/eve_auth_manager/test_public_api.py):

- Include `create_eve_auth_manager` in the canonical `service` export inventory.
- Verify the package-root object is the original function from `service.py`.
- Include the factory in public import/subprocess coverage as needed.
- Add an explicit public API test that factory construction remains lazy and
  does not load/open SQLite beyond package behavior already expected.

No external HTTP, OAuth metadata, or SQLite setup should be exercised in the
factory unit tests. Mock external resources and use `tmp_path`.

### 4. Route maintained CLI call sites through the factory

Where operational standalone commands already hold a resolved
`EveAuthManagerSettings`, replace direct
`EveAuthManager(settings.authorization_database_path)` construction with
`create_eve_auth_manager(settings)`.

Relevant command modules are under
[`cli/`](../../src/pfmsoft/eve_auth_manager/cli/), including authorize,
credentials, characters, and maintenance-adjacent service calls.

Expected behavior is unchanged; this is to ensure Eve Auth itself uses the new
settings-driven public path rather than retaining a second database mapping.
Do not alter command input/output behavior or move settings initialization into
command modules.

Retain direct constructor coverage and direct construction examples only for
advanced callers that intentionally supply storage values themselves.

### 5. Update documentation

Update [`README.md`](../../README.md):

- Make the settings-driven example the canonical embedding example:

  ```python
  settings = get_settings()
  settings = initialize_app(settings)

  with create_eve_auth_manager(
      settings,
      host_identity=identities,
  ) as manager:
      ...
  ```

- Add `create_eve_auth_manager` to package-import examples.
- Replace direct database-path service construction in maintained embedding
  examples with the factory.
- Keep one concise example showing direct `EveAuthManager(path)` construction
  remains available for advanced callers.
- Clarify that the factory accepts a resolved settings snapshot and does not
  resolve or initialize settings itself.
- Clarify that construction is side-effect-free with respect to authorization
  storage and that context entry opens and initializes resources.
- Preserve the existing security, host identity, concurrency, and access-token
  cautions.

Update maintained public API documentation only where the README is already the
public API surface. Do not rely on this prompt for release documentation.

### 6. Record the release-facing change

Add an unreleased changelog entry describing the new public factory and the
removal of the embedding caller's database-path mapping.

The implementation may update [`CHANGELOG.md`](../../CHANGELOG.md); do not post
changes to [`CHANGELOG.fragment.md`](../../CHANGELOG.fragment.md), which is
the template. No version or tag changes are expected unless the issue owner
separately requests a release.

## Acceptance criteria

- `create_eve_auth_manager(settings, *, host_identity=...)` is available from
  the package root and canonical `service.py`.
- The factory uses `settings.authorization_database_path`.
- The factory is synchronous and returns `EveAuthManager`.
- The factory does not call settings helpers, create directories/files, or open
  SQLite.
- Host identity chains retain existing validation and forwarding behavior.
- Context entry and exit preserve existing ownership and cleanup behavior.
- Direct `EveAuthManager(...)` construction continues to work.
- Missing or invalid authorization storage is reported at the same context-entry
  lifecycle point as direct construction.
- Maintained CLI call sites use one settings-to-service mapping.
- Public exports and README examples match the implemented API.
- Focused tests pass before the full suite.

## Verification

Implementation verification completed:

- `uv run pytest`: 641 tests passed.
- `uv run ruff check`: passed.
- `uv run ruff format --check`: passed.

Run the smallest relevant tests first:

```bash
uv run pytest tests/pfmsoft/eve_auth_manager/test_public_api.py
uv run pytest tests/pfmsoft/eve_auth_manager/test_service.py
```

If CLI call sites are migrated, run the targeted CLI suites that construct Eve
Auth services, then the full suite:

```bash
uv run pytest
uv run ruff check
uv run ruff format --check
```

Do not install or remove packages unless the dependency manifest changes and
the user approves the change. Do not push to GitHub or open a pull request
without explicit approval.
