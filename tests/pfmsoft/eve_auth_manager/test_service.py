"""Tests for the public application service."""

from pathlib import Path
from unittest.mock import MagicMock
from uuid import UUID

import pytest

import pfmsoft.eve_auth_manager.service as service_module
import pfmsoft.eve_auth_manager.sqlite.manager as sqlite_manager_module
from pfmsoft.eve_auth_manager.auth.request_authentication_code import (
    AuthenticationRequestParams,
)
from pfmsoft.eve_auth_manager.min_seconds import validate_min_seconds
from pfmsoft.eve_auth_manager.models import (
    AuthCredential,
    AuthorizedCharacter,
    EsiAppCredential,
    OauthToken,
    ValidatedToken,
)
from pfmsoft.eve_auth_manager.protocols import (
    CharactersNotFoundError,
    CredentialNotFoundError,
)
from pfmsoft.eve_auth_manager.service import (
    AuthorizationCodeNotReceivedError,
    CharacterIdentityMismatchError,
    EveAuthManager,
    create_eve_auth_manager,
)
from pfmsoft.eve_auth_manager.settings import EVE_AUTH_IDENTITY, EveAuthManagerSettings
from pfmsoft.eve_auth_manager.snippets.user_agent import (
    HostIdentity,
    build_user_agent,
)
from pfmsoft.eve_auth_manager.sqlite.manager import SqliteAuthManager

CREDENTIAL_ID = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")


def test_factory_uses_settings_database_path_without_side_effects(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The factory forwards the resolved database path and creates no files."""
    factory = MagicMock()
    monkeypatch.setattr(service_module, "EveAuthManager", factory)
    settings = EveAuthManagerSettings(
        application_directory=tmp_path / "eve-auth",
        authorization_database_path=tmp_path / "eve-auth/custom.sqlite",
        logging_directory=tmp_path / "eve-auth/logs",
    )

    create_eve_auth_manager(settings)

    factory.assert_called_once_with(settings.authorization_database_path)
    assert not settings.application_directory.exists()
    assert not settings.authorization_database_path.exists()


def test_factory_forwards_host_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The factory forwards a host identity chain unchanged."""
    factory = MagicMock()
    monkeypatch.setattr(service_module, "EveAuthManager", factory)
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.sqlite",
        logging_directory=tmp_path / "logs",
    )
    identities: list[HostIdentity] = [
        {"product_name": "app", "version": "v1", "contact": "ops@example.com"},
        {"product_name": "plugin"},
    ]

    create_eve_auth_manager(settings, host_identity=identities)

    factory.assert_called_once_with(
        settings.authorization_database_path,
        host_identity=identities,
    )


def test_factory_rejects_an_explicit_empty_identity_chain(tmp_path: Path) -> None:
    """The factory preserves EveAuthManager's empty-chain validation."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.sqlite",
        logging_directory=tmp_path / "logs",
    )

    with pytest.raises(ValueError, match="primary application"):
        create_eve_auth_manager(settings, host_identity=[])


def test_service_passes_identity_chain_to_sqlite_manager(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The service forwards the complete chain to its managed SQLite client."""
    factory = MagicMock()
    monkeypatch.setattr(service_module, "SqliteAuthManager", factory)
    identities: list[HostIdentity] = [
        {"product_name": "app", "version": "v1", "contact": "ops@example.com"},
        {"product_name": "plugin"},
    ]
    path = tmp_path / "auth.sqlite"

    EveAuthManager(path, host_identity=identities)

    factory.assert_called_once_with(path, host_identity=identities)


def test_service_rejects_an_explicit_empty_identity_chain(tmp_path: Path) -> None:
    """An explicit host chain must contain a primary application."""
    with pytest.raises(ValueError, match="primary application"):
        EveAuthManager(tmp_path / "auth.sqlite", host_identity=[])


@pytest.fixture
def authorization_setup(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[MagicMock, MagicMock, MagicMock]:
    """Prepare a manager and mocked OAuth operations."""
    manager = MagicMock(spec=SqliteAuthManager)
    manager.__enter__.return_value = manager
    manager.get_credential.return_value = AuthCredential(
        credential_id=CREDENTIAL_ID,
        created_at=1,
        name="main",
        description="",
        clientId="client",
        clientSecret="secret",
        callbackUrl="http://localhost:8080/callback",
        scopes=["scope"],
    )
    manager.get_all_character_ids.return_value = {}
    manager.oauth_metadata.authorization_endpoint = "https://sso.example/authorize"
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", lambda path, **kwargs: manager
    )
    request = AuthenticationRequestParams(
        redirect_url="https://sso.example/authorize?state=state",
        state="state",
        code_verifier="verifier",
        code_challenge="challenge",
    )
    monkeypatch.setattr(
        service_module, "generate_request_params", lambda **kwargs: request
    )
    token = OauthToken(
        token_data={
            "access_token": "access-token",
            "refresh_token": "refresh-token",
            "expires_in": 1200,
            "token_type": "Bearer",
        }
    )
    exchange = MagicMock(return_value=token)
    validate = MagicMock(
        return_value=ValidatedToken(
            token_data={
                "sub": "CHARACTER:EVE:42",
                "name": "Jane Capsuleer",
                "iat": 900,
                "exp": 1000,
            }
        )
    )
    monkeypatch.setattr(service_module.token_tools, "request_new_token", exchange)
    monkeypatch.setattr(service_module.token_tools, "validate_token", validate)
    return manager, exchange, validate


def test_authorize_character_uses_callback_and_stores_validated_token(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """The service performs PKCE exchange and stores the validated character."""
    manager, exchange, validate = authorization_setup
    callback = MagicMock(return_value="auth-code")

    host_identity: list[HostIdentity] = [
        {"product_name": "MyGameBot", "version": "1", "contact": "ops@example.com"},
        {"product_name": "Plugin", "version": "2"},
    ]
    with EveAuthManager(
        tmp_path / "auth.sqlite", host_identity=host_identity
    ) as service:
        result = service.authorize_character(
            character_id=42,
            credential_name="main",
            get_authorization_code=callback,
        )

    callback.assert_called_once_with(
        "https://sso.example/authorize?state=state",
        "http://localhost:8080/callback",
        "state",
    )
    assert exchange.call_args.kwargs["code_verifier"] == "verifier"
    assert exchange.call_args.kwargs["user_agent"] == build_user_agent(
        [*host_identity, EVE_AUTH_IDENTITY]
    )
    validate.assert_called_once()
    character = manager.add_character.call_args.kwargs["character"]
    assert character.character_id == 42
    assert character.credential_id == CREDENTIAL_ID
    assert result.character_name == "Jane Capsuleer"
    assert result.credential_id == CREDENTIAL_ID
    assert result.already_authorized is False
    manager.__exit__.assert_called_once_with(None, None, None)


def test_authorize_character_skips_existing_character(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """An existing authorization does not start a new OAuth flow."""
    manager, exchange, _ = authorization_setup
    manager.get_all_character_ids.return_value = {42: "Jane Capsuleer"}
    callback = MagicMock()

    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        result = service.authorize_character(
            character_id=42,
            credential_id=CREDENTIAL_ID,
            get_authorization_code=callback,
        )

    assert result.already_authorized is True
    assert result.character_name == "Jane Capsuleer"
    callback.assert_not_called()
    exchange.assert_not_called()
    manager.add_character.assert_not_called()


def test_authorize_character_rejects_wrong_character(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """A token for a different character must never be stored."""
    manager, _, validate = authorization_setup
    validate.return_value = ValidatedToken(
        token_data={
            "sub": "CHARACTER:EVE:99",
            "name": "Other",
            "iat": 900,
            "exp": 1000,
        }
    )

    with (
        EveAuthManager(tmp_path / "auth.sqlite") as service,
        pytest.raises(CharacterIdentityMismatchError, match="99.*42"),
    ):
        service.authorize_character(
            character_id=42,
            credential_id=CREDENTIAL_ID,
            get_authorization_code=lambda *_: "auth-code",
        )
    manager.add_character.assert_not_called()


def test_authorize_character_rejects_empty_code(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """An empty callback result cannot be sent to the token endpoint."""
    manager, exchange, _ = authorization_setup

    with (
        EveAuthManager(tmp_path / "auth.sqlite") as service,
        pytest.raises(AuthorizationCodeNotReceivedError),
    ):
        service.authorize_character(
            character_id=42,
            credential_id=CREDENTIAL_ID,
            get_authorization_code=lambda *_: "",
        )

    exchange.assert_not_called()
    manager.add_character.assert_not_called()


def test_authorize_character_requires_credential_selector(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """A missing credential selector fails before OAuth work."""
    manager, exchange, _ = authorization_setup
    with (
        EveAuthManager(tmp_path / "auth.sqlite") as service,
        pytest.raises(ValueError, match="credential"),
    ):
        service.authorize_character(
            character_id=42,
            get_authorization_code=lambda *_: "auth-code",
        )
    manager.get_credential.assert_not_called()
    exchange.assert_not_called()


def test_callback_failure_closes_service_resources(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Callback errors propagate while the service closes its resources."""
    manager, exchange, _ = authorization_setup

    def fail_callback(url: str, callback_url: str, state: str) -> str:
        raise TimeoutError("callback timed out")

    with (
        pytest.raises(TimeoutError, match="timed out"),
        EveAuthManager(tmp_path / "auth.sqlite") as service,
    ):
        service.authorize_character(
            character_id=42,
            credential_id=CREDENTIAL_ID,
            get_authorization_code=fail_callback,
        )

    assert manager.__exit__.call_args.args[0] is TimeoutError
    exchange.assert_not_called()


@pytest.mark.parametrize(
    ("credential_id", "credential_name"),
    [(CREDENTIAL_ID, "other-name"), (None, "main")],
)
def test_get_authorization_payload_returns_refreshed_access_token_only(
    tmp_path: Path,
    authorization_setup: tuple[MagicMock, MagicMock, MagicMock],
    credential_id: UUID | None,
    credential_name: str,
) -> None:
    """Payloads contain the selected character's fresh token, not its refresh token."""
    manager, _, _ = authorization_setup
    manager.refresh_character.return_value = AuthorizedCharacter(
        character_id=42,
        credential_id=CREDENTIAL_ID,
        character_name="Jane Capsuleer",
        expires_at=1000,
        oauth_token=OauthToken(
            token_data={
                "access_token": "fresh-access-token",
                "refresh_token": "private-refresh-token",
                "expires_in": 1200,
                "token_type": "Bearer",
            }
        ),
    )
    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        result = service.get_authorization_payload(
            credential_id=credential_id,
            credential_name=credential_name,
            character_id=42,
            min_seconds=120,
        )

    manager.get_credential.assert_called_once_with(
        credential_id=credential_id, credential_name=credential_name
    )
    manager.refresh_character.assert_called_once_with(
        credential_id=CREDENTIAL_ID, character_id=42, min_seconds=120
    )
    assert result == {
        "credential_id": str(CREDENTIAL_ID),
        "character_id": 42,
        "character_name": "Jane Capsuleer",
        "access_token": "fresh-access-token",
        "expires_at": 1000,
    }


def test_get_authorization_payload_passes_force_refresh_sentinel(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """The managed authorization API forwards the explicit force-refresh sentinel."""
    manager, _, _ = authorization_setup

    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        service.get_authorization_payload(
            credential_id=CREDENTIAL_ID,
            character_id=42,
            min_seconds=-1,
        )

    manager.refresh_character.assert_called_once_with(
        credential_id=CREDENTIAL_ID, character_id=42, min_seconds=-1
    )


@pytest.mark.parametrize("min_seconds", [-2, 1201])
def test_managed_api_rejects_invalid_min_seconds(
    tmp_path: Path,
    authorization_setup: tuple[MagicMock, MagicMock, MagicMock],
    min_seconds: int,
) -> None:
    """Managed service methods reject out-of-range and non-integer thresholds."""
    manager, _, _ = authorization_setup

    with (
        EveAuthManager(tmp_path / "auth.sqlite") as service,
        pytest.raises(ValueError, match="min_seconds"),
    ):
        service.get_authorization_payload(
            credential_id=CREDENTIAL_ID,
            character_id=42,
            min_seconds=min_seconds,
        )

    manager.get_credential.assert_not_called()
    manager.refresh_character.assert_not_called()


@pytest.mark.parametrize("min_seconds", [True, 1.5, "300", None])
def test_min_seconds_validator_rejects_non_integer_values(
    min_seconds: object,
) -> None:
    """Reject values outside the declared integer type at runtime."""
    with pytest.raises(ValueError, match="min_seconds"):
        validate_min_seconds(min_seconds)


def test_get_authorization_payload_requires_credential_selector(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Missing selectors fail before lookup or token refresh."""
    manager, _, _ = authorization_setup
    with (
        EveAuthManager(tmp_path / "auth.sqlite") as service,
        pytest.raises(ValueError, match="credential"),
    ):
        service.get_authorization_payload(character_id=42)
    manager.get_credential.assert_not_called()
    manager.refresh_character.assert_not_called()


def test_get_character_attributes_fetches_authorized_esi_endpoint(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """The service refreshes the token and calls the character attributes endpoint."""
    manager, _, _ = authorization_setup
    host_identity: list[HostIdentity] = [
        {"product_name": "MyGameBot", "version": "1", "contact": "ops@example.com"},
        {"product_name": "Plugin"},
    ]
    character = AuthorizedCharacter(
        credential_id=CREDENTIAL_ID,
        character_id=42,
        character_name="Jane Capsuleer",
        expires_at=4_600,
        oauth_token=OauthToken(
            token_data={
                "access_token": "access-token",
                "refresh_token": "refresh-token",
                "expires_in": 1200,
                "token_type": "Bearer",
            }
        ),
    )
    manager.refresh_character.return_value = character
    response = MagicMock()
    response.json.return_value = {
        "intelligence": 20,
        "memory": 21,
        "charisma": 22,
        "perception": 23,
        "willpower": 24,
    }
    manager.session.get.return_value = response

    with EveAuthManager(
        tmp_path / "auth.sqlite", host_identity=host_identity
    ) as service:
        attributes = service.get_character_attributes(
            credential_id=CREDENTIAL_ID, character_id=42
        )

    assert attributes["intelligence"] == 20
    manager.refresh_character.assert_called_once_with(
        credential_id=CREDENTIAL_ID, character_id=42, min_seconds=300
    )
    manager.session.get.assert_called_once()
    call = manager.session.get.call_args
    assert call.args[0] == (
        "https://esi.evetech.net/characters/42/attributes/?datasource=tranquility"
    )
    assert call.kwargs["headers"]["Authorization"] == "Bearer access-token"
    assert call.kwargs["headers"]["User-Agent"] == build_user_agent(
        [*host_identity, EVE_AUTH_IDENTITY]
    )


def test_add_credential_returns_identity(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Adding a credential returns its identity without exposing its secret."""
    manager, _, _ = authorization_setup
    credential = EsiAppCredential(
        name="main",
        description="",
        clientId="client",
        clientSecret="secret",
        callbackUrl="http://localhost/callback",
        scopes=[],
    )
    manager.add_credential.return_value = {CREDENTIAL_ID: "main"}

    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        result = service.add_credential(credential)

    manager.add_credential.assert_called_once_with(credential)
    assert result.credential_id == CREDENTIAL_ID
    assert result.credential_name == "main"


@pytest.mark.parametrize(
    ("credential_id", "credential_name"),
    [(CREDENTIAL_ID, "other"), (None, "main")],
)
def test_get_credential_resolves_selectors(
    tmp_path: Path,
    authorization_setup: tuple[MagicMock, MagicMock, MagicMock],
    credential_id: UUID | None,
    credential_name: str,
) -> None:
    """Credential retrieval forwards selectors using ID precedence."""
    manager, _, _ = authorization_setup
    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        result = service.get_credential(
            credential_id=credential_id, credential_name=credential_name
        )
    assert result is manager.get_credential.return_value
    manager.get_credential.assert_called_once_with(
        credential_id=credential_id, credential_name=credential_name
    )


def test_get_credential_requires_selector(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Credential retrieval rejects missing selectors before accessing storage."""
    manager, _, _ = authorization_setup
    with (
        EveAuthManager(tmp_path / "auth.sqlite") as service,
        pytest.raises(ValueError, match="credential"),
    ):
        service.get_credential()
    manager.get_credential.assert_not_called()


def test_list_credentials_and_count_authorized_characters(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Listing preserves stored credentials and counts associated characters."""
    manager, _, _ = authorization_setup
    credential = manager.get_credential.return_value
    manager.get_all_credentials.return_value = [credential]
    manager.get_all_character_ids.return_value = {42: "Jane", 43: "John"}
    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        assert service.list_credentials() == [credential]
        assert service.count_authorized_characters(credential_id=CREDENTIAL_ID) == 2
    manager.get_all_character_ids.assert_called_once_with(CREDENTIAL_ID)


def test_remove_credential_returns_identity_and_propagates_failures(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Removal delegates revocation and does not hide a missing credential."""
    manager, _, _ = authorization_setup
    manager.remove_credential.return_value = {CREDENTIAL_ID: "main"}
    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        result = service.remove_credential(credential_id=CREDENTIAL_ID)
        assert result.credential_id == CREDENTIAL_ID
        assert result.credential_name == "main"
        manager.remove_credential.side_effect = CredentialNotFoundError(
            credential_id=CREDENTIAL_ID
        )
        with pytest.raises(CredentialNotFoundError):
            service.remove_credential(credential_id=CREDENTIAL_ID)
    assert manager.remove_credential.call_count == 2


def test_credential_service_persists_and_resolves_against_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Credential operations persist across contexts and honor ID precedence."""
    monkeypatch.setattr(sqlite_manager_module, "config_http_client", MagicMock())
    monkeypatch.setattr(SqliteAuthManager, "_ensure_oauth_metadata", MagicMock())
    credential = EsiAppCredential(
        name="main",
        description="",
        clientId="client",
        clientSecret="secret",
        callbackUrl="http://localhost/callback",
        scopes=[],
    )
    db_path = tmp_path / "auth.sqlite"
    with EveAuthManager(db_path) as service:
        identity = service.add_credential(credential)

    with EveAuthManager(db_path) as service:
        stored = service.get_credential(
            credential_id=identity.credential_id, credential_name="nonexistent"
        )
        assert stored.name == "main"
        assert service.get_credential(credential_name="main") == stored
        assert service.list_credentials() == [stored]
        assert (
            service.count_authorized_characters(credential_id=identity.credential_id)
            == 0
        )
        assert (
            service.remove_credential(credential_id=identity.credential_id) == identity
        )
        assert service.list_credentials() == []
        with pytest.raises(CredentialNotFoundError):
            service.get_credential(credential_name="main")


def test_character_retrieval_and_listing(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Character operations return stored models and token-free identities."""
    manager, _, _ = authorization_setup
    character = MagicMock(spec=AuthorizedCharacter)
    manager.get_character.return_value = character
    manager.get_all_characters.return_value = [character]
    manager.get_all_character_ids.return_value = {42: "Jane"}

    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        assert (
            service.get_character(credential_id=CREDENTIAL_ID, character_id=42)
            is character
        )
        assert service.list_characters(credential_id=CREDENTIAL_ID) == [character]
        identities = service.list_character_identities(credential_id=CREDENTIAL_ID)

    assert [(item.character_id, item.character_name) for item in identities] == [
        (42, "Jane")
    ]
    manager.get_character.assert_called_once_with(CREDENTIAL_ID, 42)
    manager.get_all_characters.assert_called_once_with(CREDENTIAL_ID)


def test_refresh_character_operations_forward_selection_and_lifetime(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Single and bulk refresh preserve their selection and lifetime thresholds."""
    manager, _, _ = authorization_setup
    character = MagicMock(spec=AuthorizedCharacter)
    manager.refresh_character.return_value = character
    manager.refresh_characters.return_value = [character]

    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        assert (
            service.refresh_character(
                credential_id=CREDENTIAL_ID, character_id=42, min_seconds=0
            )
            is character
        )
        assert service.refresh_characters(
            credential_id=CREDENTIAL_ID, character_ids={42, 43}
        ) == [character]
        service.refresh_characters(credential_id=CREDENTIAL_ID)

    manager.refresh_character.assert_called_once_with(CREDENTIAL_ID, 42, min_seconds=0)
    assert manager.refresh_characters.call_args_list[0].kwargs == {
        "character_ids": {42, 43},
        "min_seconds": 300,
    }
    assert manager.refresh_characters.call_args_list[1].kwargs["character_ids"] is None


@pytest.mark.parametrize("selection", [None, set(), {42}])
def test_revoke_characters_preserves_selection_and_errors(
    tmp_path: Path,
    authorization_setup: tuple[MagicMock, MagicMock, MagicMock],
    selection: set[int] | None,
) -> None:
    """None means all, while an empty set stays empty; failures propagate."""
    manager, _, _ = authorization_setup
    manager.revoke_characters.return_value = {42: "Jane"} if selection != set() else {}
    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        result = service.revoke_characters(
            credential_id=CREDENTIAL_ID, character_ids=selection
        )
        assert [(item.character_id, item.character_name) for item in result] == (
            [(42, "Jane")] if selection != set() else []
        )
        manager.revoke_characters.assert_called_once_with(CREDENTIAL_ID, selection)
        manager.revoke_characters.side_effect = CharactersNotFoundError(
            credential_id=CREDENTIAL_ID, character_ids={99}
        )
        with pytest.raises(CharactersNotFoundError):
            service.revoke_characters(credential_id=CREDENTIAL_ID, character_ids={99})
