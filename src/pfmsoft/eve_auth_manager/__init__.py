"""The Authentication Manager module."""

from importlib import import_module
from importlib.metadata import version
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
        DecodeTokenError,
        NewTokenRequestError,
        TokenRefreshError,
        TokenRevocationError,
        TokenValidationError,
    )
    from pfmsoft.eve_auth_manager.min_seconds import MinSeconds
    from pfmsoft.eve_auth_manager.models import (
        AuthCredential,
        AuthorizedCharacter,
        AuthorizedDict,
        EsiAppCredential,
        OAuthMetadataTD,
        OAuthMetadataTimestamped,
        OauthToken,
        ValidatedToken,
    )
    from pfmsoft.eve_auth_manager.name_lookup import (
        NameLookupEntity,
        NameLookupResult,
        lookup_names,
    )
    from pfmsoft.eve_auth_manager.protocols import (
        AuthManagerError,
        AuthManagerProtocol,
        CharacterIdentityMismatchError,
        CharacterNotFoundError,
        CharactersNotFoundError,
        CredentialNotFoundError,
    )
    from pfmsoft.eve_auth_manager.service import (
        AuthorizationCallbackError,
        AuthorizationCodeNotReceivedError,
        CharacterAttributesRequestError,
        CharacterAuthorizationResult,
        CharacterIdentity,
        CredentialIdentity,
        EveAuthManager,
        create_eve_auth_manager,
    )
    from pfmsoft.eve_auth_manager.settings import (
        EveAuthManagerSettings,
        get_config_path,
        get_settings,
        initialize_app,
        initialize_config,
        merge_config_settings,
        read_config_file,
        reset_config,
    )
    from pfmsoft.eve_auth_manager.snippets.user_agent import (
        HostIdentity,
        build_user_agent,
    )
    from pfmsoft.eve_auth_manager.sqlite.maintenance import (
        check_database,
        reset_database,
        vacuum_database,
    )
    from pfmsoft.eve_auth_manager.sqlite.manager import SqliteAuthManager

__project_namespace__ = "pfmsoft"
__author__ = "Chad Lowe"
__email__ = "pfmsoft.dev@gmail.com"
__app_name__ = "pfmsoft-eve-auth-manager"  # Must match the name in pyproject.toml, used in determining the app_dir and other paths.
__version__ = version(__app_name__)
__description__ = "CLI and API helpers for acquiring, storing, and refreshing EVE Online ESI OAuth tokens"
__release__ = __version__
__url__ = "https://github.com/DonalChilde/pfmsoft-eve-auth-manager"
__license__ = "MIT"

_EXPORT_MODULES: dict[str, tuple[str, ...]] = {
    "auth.oauth_tokens": (
        "DecodeTokenError",
        "NewTokenRequestError",
        "TokenRefreshError",
        "TokenRevocationError",
        "TokenValidationError",
    ),
    "models": (
        "AuthCredential",
        "AuthorizedCharacter",
        "AuthorizedDict",
        "EsiAppCredential",
        "OAuthMetadataTD",
        "OAuthMetadataTimestamped",
        "OauthToken",
        "ValidatedToken",
    ),
    "min_seconds": ("MinSeconds",),
    "name_lookup": ("NameLookupEntity", "NameLookupResult", "lookup_names"),
    "protocols": (
        "AuthManagerError",
        "AuthManagerProtocol",
        "CharacterNotFoundError",
        "CharactersNotFoundError",
        "CredentialNotFoundError",
    ),
    "service": (
        "AuthorizationCallbackError",
        "AuthorizationCodeNotReceivedError",
        "CharacterAttributesRequestError",
        "CharacterAuthorizationResult",
        "CharacterIdentity",
        "CharacterIdentityMismatchError",
        "CredentialIdentity",
        "EveAuthManager",
        "create_eve_auth_manager",
    ),
    "settings": (
        "EveAuthManagerSettings",
        "get_config_path",
        "get_settings",
        "initialize_app",
        "initialize_config",
        "merge_config_settings",
        "read_config_file",
        "reset_config",
    ),
    "sqlite.maintenance": ("check_database", "reset_database", "vacuum_database"),
    "sqlite.manager": ("SqliteAuthManager",),
    "snippets.user_agent": ("HostIdentity", "build_user_agent"),
}
_EXPORTS = {name: module for module, names in _EXPORT_MODULES.items() for name in names}
__all__ = [
    "AuthCredential",
    "AuthManagerError",
    "AuthManagerProtocol",
    "AuthorizationCallbackError",
    "AuthorizationCodeNotReceivedError",
    "AuthorizedCharacter",
    "AuthorizedDict",
    "CharacterAttributesRequestError",
    "CharacterAuthorizationResult",
    "CharacterIdentity",
    "CharacterIdentityMismatchError",
    "CharacterNotFoundError",
    "CharactersNotFoundError",
    "CredentialIdentity",
    "CredentialNotFoundError",
    "DecodeTokenError",
    "EsiAppCredential",
    "EveAuthManager",
    "EveAuthManagerSettings",
    "HostIdentity",
    "MinSeconds",
    "NameLookupEntity",
    "NameLookupResult",
    "NewTokenRequestError",
    "OAuthMetadataTD",
    "OAuthMetadataTimestamped",
    "OauthToken",
    "SqliteAuthManager",
    "TokenRefreshError",
    "TokenRevocationError",
    "TokenValidationError",
    "ValidatedToken",
    "build_user_agent",
    "check_database",
    "create_eve_auth_manager",
    "get_config_path",
    "get_settings",
    "initialize_app",
    "initialize_config",
    "lookup_names",
    "merge_config_settings",
    "read_config_file",
    "reset_config",
    "reset_database",
    "vacuum_database",
]


def __getattr__(name: str) -> object:
    """Load public API objects only when requested."""
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(import_module(f".{module}", __name__), name)


def __dir__() -> list[str]:
    """Include lazy public exports in module introspection."""
    return sorted(set(globals()) | set(__all__))
