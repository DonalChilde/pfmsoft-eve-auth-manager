# Changelog Fragment

<!-- fragment-begin -->

## [Unreleased](https://github.com/DonalChilde/pfmsoft-eve-auth-manager/compare/_PREVIOUS_TAG_...dev) _RELEASE_DATE_ISO_

### Whats Changed in UNRELEASED

_Overview of the changes_

### Added

### Changed

- Add `msgspec` as the foundation for validation and serialization migration.

### Deprecated

### Removed

- Remove the `pfmsoft-eve-snippets` dependency in favor of local HTTP,
  SQLite, JSON, file-output, and Markdown helpers.

### Fixed

- Validate OAuth token responses and decoded JWT claims with `msgspec`, mapping
  malformed successful responses to the existing domain exceptions.

### Security

<!-- fragment-end -->
