"""Tests for the public application service."""

from pathlib import Path
from unittest.mock import MagicMock
from uuid import UUID

import pytest

import pfmsoft.eve_auth_manager.service as service_module
from pfmsoft.eve_auth_manager.auth.request_authentication_code import (
    AuthenticationRequestParams,
)
from pfmsoft.eve_auth_manager.models import (
    AuthCredential,
    AuthorizedCharacter,
    OauthToken,
    ValidatedToken,
)
from pfmsoft.eve_auth_manager.service import (
    AuthorizationCodeNotReceivedError,
    CharacterIdentityMismatchError,
    EveAuthManager,
)
from pfmsoft.eve_auth_manager.sqlite.manager import SqliteAuthManager

CREDENTIAL_ID = UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")


@pytest.fixture
def authorization_setup(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[MagicMock, MagicMock, MagicMock]:
    """Prepare a manager and mocked OAuth operations."""
    manager = MagicMock(spec=SqliteAuthManager)
    manager.__enter__.return_value = manager
    manager.get_credential.return_value = AuthCredential(
        cred_id=CREDENTIAL_ID,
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
    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: manager)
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

    with EveAuthManager(tmp_path / "auth.sqlite") as service:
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
    validate.assert_called_once()
    character = manager.add_character.call_args.kwargs["character"]
    assert character.character_id == 42
    assert character.cred_id == CREDENTIAL_ID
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
        token_data={"sub": "CHARACTER:EVE:99", "name": "Other", "exp": 1000}
    )

    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        with pytest.raises(CharacterIdentityMismatchError, match="99.*42"):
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

    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        with pytest.raises(AuthorizationCodeNotReceivedError):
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
    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        with pytest.raises(ValueError, match="credential"):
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

    with pytest.raises(TimeoutError, match="timed out"):
        with EveAuthManager(tmp_path / "auth.sqlite") as service:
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
        cred_id=CREDENTIAL_ID,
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
        cred_id=credential_id, cred_name=credential_name
    )
    manager.refresh_character.assert_called_once_with(
        cred_id=CREDENTIAL_ID, character_id=42, min_seconds=120
    )
    assert result == {
        "cred_id": str(CREDENTIAL_ID),
        "character_id": 42,
        "character_name": "Jane Capsuleer",
        "access_token": "fresh-access-token",
        "expires_at": 1000,
    }


def test_get_authorization_payload_requires_credential_selector(
    tmp_path: Path, authorization_setup: tuple[MagicMock, MagicMock, MagicMock]
) -> None:
    """Missing selectors fail before lookup or token refresh."""
    manager, _, _ = authorization_setup
    with EveAuthManager(tmp_path / "auth.sqlite") as service:
        with pytest.raises(ValueError, match="credential"):
            service.get_authorization_payload(character_id=42)
    manager.get_credential.assert_not_called()
    manager.refresh_character.assert_not_called()
