# Eve Auth Manager

Eve Auth Manager helps EVE Online applications acquire, store, refresh, and
revoke ESI authorization tokens. Use the `eve-auth` command-line tool directly
or integrate the Python API into another application.

## Start here

- [Get started](getting-started.md): install the project, register an ESI
  application, authorize a character, and obtain an access-token payload.
- [CLI guide](cli.md): manage credentials and characters, produce JSON, and
  maintain the database.
- [Python API](api.md): initialize settings and use the manager from Python.
- [Configuration](configuration.md): select an application directory and
  configure logging.
- [Security and operations](security.md): protect stored secrets and coordinate
  token refreshes.
- [Troubleshooting](troubleshooting.md): investigate common failures.

!!! warning "The database contains secrets"

    The local SQLite database is not encrypted. Protect it, its backups, and
    any token-bearing output with filesystem permissions. Read
    [Security and operations](security.md) before using real credentials.

The project requires Python 3.15 or newer. The
[source repository](https://github.com/DonalChilde/pfmsoft-eve-auth-manager)
contains the application, tests, and contributor information.
