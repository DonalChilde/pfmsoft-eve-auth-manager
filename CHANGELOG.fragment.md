# Changelog Fragment

<!-- fragment-begin -->

## [Unreleased](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/compare/_PREVIOUS_TAG_...dev) _RELEASE_DATE_ISO_

### Whats Changed in UNRELEASED

_Overview of the changes_

### Added

### Changed

- Add `msgspec` as the foundation for validation and serialization migration.
- Use `msgspec` and `python-dotenv` for configuration, CLI input/output, and
  API response validation instead of direct Pydantic usage.
- Add a packaged `default_config.toml` and configurable root `log_level`.

### Deprecated

### Removed

- Remove the `pfmsoft-eve-snippets` dependency in favor of local HTTP,
  SQLite, JSON, file-output, and Markdown helpers.
- Remove direct dependencies on `pydantic` and `pydantic-settings`.
- Remove the obsolete environment settings wrapper and unused `pyyaml`
  dependency.
- Remove the obsolete `EveAuthManagerSettingsPydantic` compatibility name.

### Fixed

- Validate OAuth token responses and decoded JWT claims with `msgspec`, mapping
  malformed successful responses to the existing domain exceptions.

### Security

<!-- fragment-end -->
