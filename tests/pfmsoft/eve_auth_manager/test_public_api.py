"""Tests for the public package namespace."""

import importlib
import subprocess
import sys

import pytest

import pfmsoft.eve_auth_manager as package


@pytest.mark.parametrize(
    ("module", "names"),
    [
        (
            "settings",
            [
                "EveAuthManagerEnvironmentSettings",
                "EveAuthManagerSettings",
                "get_config_path",
                "get_settings",
                "initialize_app",
                "initialize_config",
                "merge_config_settings",
                "read_config_file",
                "reset_config",
            ],
        ),
        ("snippets.user_agent", ["HostIdentity", "build_user_agent"]),
        ("sqlite.manager", ["SqliteAuthManager"]),
        (
            "protocols",
            [
                "AuthManagerProtocol",
                "AuthManagerError",
                "CredentialNotFoundError",
                "CharacterNotFoundError",
                "CharactersNotFoundError",
            ],
        ),
        (
            "models",
            [
                "EsiAppCredential",
                "AuthCredential",
                "AuthorizedCharacter",
                "OauthToken",
                "ValidatedToken",
                "OAuthMetadataTD",
                "OAuthMetadataTimestamped",
                "AuthorizedDict",
            ],
        ),
        ("min_seconds", ["MinSeconds"]),
        (
            "service",
            [
                "EveAuthManager",
                "CredentialIdentity",
                "CharacterIdentity",
                "CharacterAuthorizationResult",
                "AuthorizationCallbackError",
                "AuthorizationCodeNotReceivedError",
                "CharacterIdentityMismatchError",
                "CharacterAttributesRequestError",
            ],
        ),
        (
            "auth.oauth_tokens",
            [
                "TokenValidationError",
                "NewTokenRequestError",
                "TokenRefreshError",
                "TokenRevocationError",
                "DecodeTokenError",
            ],
        ),
        ("name_lookup", ["NameLookupEntity", "NameLookupResult", "lookup_names"]),
        ("sqlite.maintenance", ["check_database", "reset_database", "vacuum_database"]),
    ],
)
def test_public_exports_are_original_objects(module: str, names: list[str]) -> None:
    """Canonical imports expose the actual maintained types and operations."""
    origin = importlib.import_module(f"pfmsoft.eve_auth_manager.{module}")
    for name in names:
        assert name in package.__all__
        assert getattr(package, name) is getattr(origin, name)


def test_importing_package_is_lightweight_and_exports_are_importable() -> None:
    """Fresh package imports avoid loading the service until it is requested."""
    code = """
import sys
import pfmsoft.eve_auth_manager
assert 'pfmsoft.eve_auth_manager.service' not in sys.modules
assert 'pfmsoft.eve_auth_manager.sqlite.manager' not in sys.modules
from pfmsoft.eve_auth_manager import EveAuthManager, get_settings, SqliteAuthManager
from pfmsoft.eve_auth_manager.service import EveAuthManager as Service
assert EveAuthManager is Service
from pfmsoft.eve_auth_manager import *
"""
    subprocess.run(
        [sys.executable, "-c", code], check=True, capture_output=True, text=True
    )


def test_unknown_package_attribute_raises_attribute_error() -> None:
    """Missing names do not masquerade as public exports."""
    name = "not_a_public_api"
    with pytest.raises(AttributeError):
        getattr(package, name)


def test_public_exports_are_discoverable() -> None:
    """Public names are visible through standard module introspection."""
    assert set(package.__all__).issubset(dir(package))
