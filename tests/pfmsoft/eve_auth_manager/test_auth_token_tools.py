"""Tests for high-level token helper wrappers."""

import asyncio
from uuid import UUID

import pytest

from pfmsoft.eve_auth_manager.auth import token_tools
from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
    DecodeTokenError,
    NewTokenRequestError,
    TokenRefreshError,
)
from pfmsoft.eve_auth_manager.models import (
    OAuthMetadataTimestamped,
    OauthToken,
    ValidatedToken,
)


class OAuthResponseStub:
    """Response double for token wrapper tests that replace HTTP operations."""

    status_code = 200

    def raise_for_status(self) -> None:
        """Reject unexpected HTTP response use."""
        raise AssertionError("Unexpected HTTP response use")

    def json(self) -> object:
        """Reject unexpected HTTP response use."""
        raise AssertionError("Unexpected HTTP response use")


class OAuthSessionStub:
    """Synchronous client double for wrapper tests."""

    def post(
        self, url: str, *, headers: dict[str, str], data: dict[str, str]
    ) -> OAuthResponseStub:
        """Reject unexpected HTTP requests."""
        raise AssertionError("Unexpected HTTP request")


class AsyncOAuthSessionStub:
    """Asynchronous client double for wrapper tests."""

    async def post(
        self, url: str, *, headers: dict[str, str], data: dict[str, str]
    ) -> OAuthResponseStub:
        """Reject unexpected HTTP requests."""
        raise AssertionError("Unexpected HTTP request")


class SigningKeyStub:
    """Signing-key double for token wrapper tests."""

    key = "test-signing-key"


class JwksClientStub:
    """JWKS client double for token wrapper tests."""

    def get_signing_key(self, kid: str) -> SigningKeyStub:
        """Reject unexpected signing-key lookups."""
        raise AssertionError(f"Unexpected signing-key lookup: {kid}")


def _oauth_metadata() -> OAuthMetadataTimestamped:
    """Create OAuth metadata for token helper tests."""
    return OAuthMetadataTimestamped(
        metadata={
            "issuer": ["https://issuer.example"],
            "authorization_endpoint": "https://issuer.example/authorize",
            "token_endpoint": "https://issuer.example/token",
            "jwks_uri": "https://issuer.example/jwks",
            "revocation_endpoint": "https://issuer.example/revoke",
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_signing_alg_values_supported": ["RS256"],
        },
        timestamp=123,
    )


def test_token_tool_request_refresh_revoke_validate_and_create_wrappers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Synchronous wrappers should delegate to oauth helpers with metadata."""
    metadata = _oauth_metadata()
    session = OAuthSessionStub()
    jwks_client = JwksClientStub()
    events: dict[str, dict[str, object]] = {}

    def fake_request_token(**kwargs: object) -> dict[str, object]:
        events["request"] = kwargs
        return {
            "access_token": "access",
            "refresh_token": "refresh",
            "expires_in": 10,
            "token_type": "Bearer",
        }

    def fake_refresh_token(**kwargs: object) -> dict[str, object]:
        events["refresh"] = kwargs
        return {
            "access_token": "fresh-access",
            "refresh_token": "fresh-refresh",
            "expires_in": 20,
            "token_type": "Bearer",
        }

    def fake_revoke_refresh_token(**kwargs: object) -> dict[str, object]:
        events["revoke"] = kwargs
        return {"revoked": True}

    def fake_validate_jwt_token(**kwargs: object) -> dict[str, object]:
        events["validate"] = kwargs
        return {
            "sub": "CHARACTER:EVE:99",
            "name": "Pilot 99",
            "iat": 100,
            "exp": 200,
        }

    monkeypatch.setattr(
        token_tools.oauth_helpers,
        "request_token",
        fake_request_token,
    )
    monkeypatch.setattr(
        token_tools.oauth_helpers,
        "refresh_token",
        fake_refresh_token,
    )
    monkeypatch.setattr(
        token_tools.oauth_helpers,
        "revoke_refresh_token",
        fake_revoke_refresh_token,
    )
    monkeypatch.setattr(
        token_tools.oauth_helpers,
        "validate_jwt_token",
        fake_validate_jwt_token,
    )

    requested = token_tools.request_new_token(
        session,
        client_id="client-id",
        authorization_code="auth-code",
        code_verifier="verifier",
        oauth_metadata=metadata,
        user_agent="host-agent",
    )
    refreshed = token_tools.refresh_existing_token(
        session,
        refresh_token="refresh-me",
        client_id="client-id",
        oauth_metadata=metadata,
        user_agent="host-agent",
    )
    revoked = token_tools.revoke_refresh_token(
        session,
        refresh_token="refresh-me",
        client_id="client-id",
        oauth_metadata=metadata,
        user_agent="host-agent",
    )
    validated = token_tools.validate_token(
        "jwt-token",
        jwks_client=jwks_client,
        oauth_metadata=metadata,
    )
    created = token_tools.create_character_token(
        UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), refreshed, validated
    )

    assert isinstance(requested, OauthToken)
    assert requested.access_token == "access"
    assert isinstance(refreshed, OauthToken)
    assert refreshed.refresh_token == "fresh-refresh"
    assert revoked == {"revoked": True}
    assert isinstance(validated, ValidatedToken)
    assert validated.character_id == 99
    assert created.character_id == 99
    assert created.character_name == "Pilot 99"
    assert created.oauth_token is refreshed

    assert events["request"] == {
        "client_id": "client-id",
        "authorization_code": "auth-code",
        "code_verifier": "verifier",
        "token_endpoint": metadata.token_endpoint,
        "session": session,
        "user_agent": "host-agent",
    }
    assert events["refresh"] == {
        "refresh_token": "refresh-me",
        "client_id": "client-id",
        "token_endpoint": metadata.token_endpoint,
        "session": session,
        "user_agent": "host-agent",
    }
    assert events["revoke"] == {
        "refresh_token": "refresh-me",
        "revocation_endpoint": metadata.revocation_endpoint,
        "client_id": "client-id",
        "session": session,
        "user_agent": "host-agent",
    }
    assert events["validate"] == {
        "access_token": "jwt-token",
        "audience": token_tools.AUDIENCE,
        "jwks_client": jwks_client,
        "issuers": metadata.issuers,
    }


def test_async_token_tool_wrappers_delegate_to_async_oauth_helpers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Async wrappers should delegate and wrap results in OauthToken."""
    metadata = _oauth_metadata()
    session = AsyncOAuthSessionStub()
    events: dict[str, dict[str, object]] = {}

    async def fake_request_token(**kwargs: object) -> dict[str, object]:
        events["request"] = kwargs
        return {
            "access_token": "access",
            "refresh_token": "refresh",
            "expires_in": 10,
            "token_type": "Bearer",
        }

    async def fake_refresh_token(**kwargs: object) -> dict[str, object]:
        events["refresh"] = kwargs
        return {
            "access_token": "fresh-access",
            "refresh_token": "fresh-refresh",
            "expires_in": 20,
            "token_type": "Bearer",
        }

    monkeypatch.setattr(
        token_tools.oauth_helpers, "async_request_token", fake_request_token
    )
    monkeypatch.setattr(
        token_tools.oauth_helpers, "async_refresh_token", fake_refresh_token
    )

    requested = asyncio.run(
        token_tools.async_request_new_token(
            session,
            client_id="client-id",
            authorization_code="auth-code",
            code_verifier="verifier",
            oauth_metadata=metadata,
            user_agent="async-host-agent",
        )
    )
    refreshed = asyncio.run(
        token_tools.async_refresh_existing_token(
            session,
            refresh_token="refresh-me",
            client_id="client-id",
            oauth_metadata=metadata,
            user_agent="async-host-agent",
        )
    )

    assert requested.access_token == "access"
    assert refreshed.refresh_token == "fresh-refresh"
    assert events["request"]["token_endpoint"] == metadata.token_endpoint
    assert events["refresh"]["token_endpoint"] == metadata.token_endpoint
    assert events["request"]["user_agent"] == "async-host-agent"
    assert events["refresh"]["user_agent"] == "async-host-agent"


@pytest.mark.parametrize(
    ("operation", "error_type"),
    [
        ("request", NewTokenRequestError),
        ("refresh", TokenRefreshError),
    ],
)
def test_sync_token_wrappers_reject_invalid_provider_responses(
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    error_type: type[Exception],
) -> None:
    """Malformed successful provider responses should become domain errors."""
    metadata = _oauth_metadata()
    invalid_response = {"access_token": "access"}
    monkeypatch.setattr(
        token_tools.oauth_helpers,
        "request_token",
        lambda **kwargs: invalid_response,
    )
    monkeypatch.setattr(
        token_tools.oauth_helpers,
        "refresh_token",
        lambda **kwargs: invalid_response,
    )

    with pytest.raises(error_type, match="invalid token response"):
        if operation == "request":
            token_tools.request_new_token(
                OAuthSessionStub(),
                client_id="client-id",
                authorization_code="auth-code",
                code_verifier="verifier",
                oauth_metadata=metadata,
            )
        else:
            token_tools.refresh_existing_token(
                OAuthSessionStub(),
                refresh_token="refresh",
                client_id="client-id",
                oauth_metadata=metadata,
            )


@pytest.mark.parametrize(
    ("operation", "error_type"),
    [
        ("request", NewTokenRequestError),
        ("refresh", TokenRefreshError),
    ],
)
def test_async_token_wrappers_reject_invalid_provider_responses(
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
    error_type: type[Exception],
) -> None:
    """Malformed successful async provider responses should become domain errors."""
    metadata = _oauth_metadata()

    async def invalid_response(**kwargs: object) -> dict[str, str]:
        return {"access_token": "access"}

    monkeypatch.setattr(
        token_tools.oauth_helpers,
        "async_request_token",
        invalid_response,
    )
    monkeypatch.setattr(
        token_tools.oauth_helpers,
        "async_refresh_token",
        invalid_response,
    )

    with pytest.raises(error_type, match="invalid token response"):
        if operation == "request":
            asyncio.run(
                token_tools.async_request_new_token(
                    AsyncOAuthSessionStub(),
                    client_id="client-id",
                    authorization_code="auth-code",
                    code_verifier="verifier",
                    oauth_metadata=metadata,
                )
            )
        else:
            asyncio.run(
                token_tools.async_refresh_existing_token(
                    AsyncOAuthSessionStub(),
                    refresh_token="refresh",
                    client_id="client-id",
                    oauth_metadata=metadata,
                )
            )


def test_validate_token_rejects_invalid_decoded_claims(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Malformed decoded JWT claims should become a token decode error."""
    monkeypatch.setattr(
        token_tools.oauth_helpers,
        "validate_jwt_token",
        lambda **kwargs: {"sub": "not-an-eve-character", "name": "Pilot"},
    )

    with pytest.raises(DecodeTokenError, match="invalid token claims"):
        token_tools.validate_token(
            "access-token",
            jwks_client=JwksClientStub(),
            oauth_metadata=_oauth_metadata(),
        )
