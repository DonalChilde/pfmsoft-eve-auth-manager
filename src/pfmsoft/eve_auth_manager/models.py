"""Domain models for Eve Auth Manager credentials, tokens, characters, and OAuth metadata."""

from dataclasses import dataclass, field
from typing import Annotated, Any, TypedDict, cast
from uuid import UUID

import msgspec
from whenever import Instant


class _OauthTokenPayload(msgspec.Struct, forbid_unknown_fields=False):
    """Required fields in an OAuth token endpoint response."""

    access_token: Annotated[str, msgspec.Meta(min_length=1)]
    refresh_token: Annotated[str, msgspec.Meta(min_length=1)]
    expires_in: Annotated[int, msgspec.Meta(gt=0)]
    token_type: Annotated[str, msgspec.Meta(min_length=1)]


class _ValidatedTokenPayload(msgspec.Struct, forbid_unknown_fields=False):
    """Required claims in an EVE OAuth access token."""

    sub: Annotated[str, msgspec.Meta(pattern=r"^CHARACTER:EVE:[0-9]+$", min_length=1)]
    name: Annotated[str, msgspec.Meta(min_length=1)]
    iat: int
    exp: int


def validate_oauth_token_data(token_data: object) -> dict[str, Any]:
    """Validate and copy OAuth token response data with msgspec."""
    msgspec.convert(token_data, _OauthTokenPayload)
    if not isinstance(token_data, dict):
        raise msgspec.ValidationError("Expected an OAuth token object.")
    return dict(token_data)


def validate_validated_token_data(token_data: object) -> dict[str, Any]:
    """Validate and copy decoded JWT claims with msgspec."""
    msgspec.convert(token_data, _ValidatedTokenPayload)
    if not isinstance(token_data, dict):
        raise msgspec.ValidationError("Expected a decoded JWT object.")
    return dict(token_data)


@dataclass(slots=True, kw_only=True, frozen=True)
class EsiAppCredential:
    """EVE application credential.

    Field names match the JSON keys returned by the ESI app registration page.
    https://developers.eveonline.com/applications
    """

    name: str
    description: str
    clientId: str
    clientSecret: str
    callbackUrl: str
    scopes: list[str] = field(default_factory=list[str])


@dataclass(slots=True, kw_only=True, frozen=True)
class AuthCredential(EsiAppCredential):
    """Stored application credential with database identity and creation timestamp."""

    credential_id: UUID
    """Identifier used to distinguish between multiple credential sets."""
    created_at: int
    """The timestamp of when the credential was created, in seconds since the epoch."""


@dataclass(slots=True, frozen=True)
class OauthToken:
    """Wrapper around a raw OAuth token response payload.

    Exposes typed accessors for the token fields required by the application.
    The wrapped mapping is expected to contain the standard OAuth token keys
    returned by the EVE SSO.
    """

    token_data: dict[str, Any]

    def __post_init__(self) -> None:
        """Validate the required OAuth response fields."""
        object.__setattr__(
            self, "token_data", validate_oauth_token_data(self.token_data)
        )

    @property
    def access_token(self) -> str:
        """Return the access token string."""
        return cast(str, self.token_data["access_token"])

    @property
    def refresh_token(self) -> str:
        """Return the refresh token string."""
        return cast(str, self.token_data["refresh_token"])

    @property
    def expires_in(self) -> int:
        """Return the original lifetime in seconds from the token response.

        This value does not decrease with time. Use `AuthorizedCharacter.expires_in`
        for the remaining lifetime of a stored character's access token.
        """
        return cast(int, self.token_data["expires_in"])

    @property
    def token_type(self) -> str:
        """Return the token type."""
        return cast(str, self.token_data["token_type"])


@dataclass(slots=True, frozen=True)
class ValidatedToken:
    """Wrapper around validated JWT claims returned from token verification.

    Provides typed accessors for the EVE character identity and token timing
    claims used by the application. Direct construction checks the required
    claim shapes only; it does not verify a JWT signature or authenticate the
    claims. Supply claims obtained from token verification.
    """

    token_data: dict[str, Any]

    def __post_init__(self) -> None:
        """Validate the required decoded JWT claims."""
        object.__setattr__(
            self, "token_data", validate_validated_token_data(self.token_data)
        )

    @property
    def character_id(self) -> int:
        """Return the EVE character ID parsed from the JWT sub claim."""
        sub = cast(str, self.token_data["sub"])
        prefix = "CHARACTER:EVE:"
        character_id_str = sub[len(prefix) :]
        return int(character_id_str)

    @property
    def character_name(self) -> str:
        """Return the character name."""
        return cast(str, self.token_data["name"])

    @property
    def issued_at(self) -> int:
        """Return the token issuance time as a UNIX timestamp."""
        return cast(int, self.token_data["iat"])

    @property
    def expires_at(self) -> int:
        """Return the token expiration time as a UNIX timestamp."""
        return cast(int, self.token_data["exp"])


@dataclass(slots=True, frozen=True)
class AuthorizedCharacter:
    """Authorized EVE character linked to a stored credential and token state."""

    character_id: int
    """The ID of the character."""
    credential_id: UUID
    """The ID of the credential."""
    character_name: str
    """The name of the character."""
    expires_at: int
    """Expiration time as a UNIX timestamp."""
    oauth_token: OauthToken
    """The OAuth token for the character."""

    @property
    def expires_in(self) -> int:
        """Return the number of seconds until the token expires."""
        return self.expires_at - Instant.now().timestamp()

    @property
    def auth_headers(self) -> dict[str, str]:
        """Return the auth headers to use for authenticated requests to ESI."""
        return {"Authorization": f"Bearer {self.oauth_token.access_token}"}

    @property
    def access_token(self) -> str:
        """Return the access token string."""
        return self.oauth_token.access_token


class OAuthMetadataTD(TypedDict):
    """TypedDict representing the OAuth provider metadata discovery document."""

    issuer: str | list[str]
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    revocation_endpoint: str
    code_challenge_methods_supported: list[str]
    token_endpoint_auth_signing_alg_values_supported: list[str]


@dataclass(slots=True, frozen=True)
class OAuthMetadataTimestamped:
    """OAuth metadata paired with the timestamp when it was fetched."""

    metadata: OAuthMetadataTD
    """The OAuth metadata as a dictionary."""
    timestamp: int
    """The timestamp of when the metadata was fetched, in seconds since the epoch."""

    @property
    def timestamp_instant(self) -> Instant:
        """Return the fetch timestamp as a whenever.Instant."""
        return Instant.from_timestamp(self.timestamp)

    @property
    def issuers(self) -> list[str]:
        """Return the issuer metadata normalized to a list of strings."""
        value = self.metadata["issuer"]
        if isinstance(value, str):
            return [value]
        return value

    @property
    def authorization_endpoint(self) -> str:
        """The authorization endpoint of the OAuth metadata."""
        return self.metadata["authorization_endpoint"]

    @property
    def token_endpoint(self) -> str:
        """The token endpoint of the OAuth metadata."""
        return self.metadata["token_endpoint"]

    @property
    def jwks_uri(self) -> str:
        """The JWKS URI of the OAuth metadata."""
        return self.metadata["jwks_uri"]

    @property
    def revocation_endpoint(self) -> str:
        """The revocation endpoint of the OAuth metadata."""
        return self.metadata["revocation_endpoint"]

    @property
    def code_challenge_methods_supported(self) -> list[str]:
        """The code challenge methods supported by the OAuth metadata."""
        return self.metadata["code_challenge_methods_supported"]

    @property
    def token_endpoint_auth_signing_alg_values_supported(self) -> list[str]:
        """The token endpoint auth signing algorithms supported by the OAuth metadata."""
        return self.metadata["token_endpoint_auth_signing_alg_values_supported"]


class AuthorizedDict(TypedDict):
    """TypedDict for an authorized character.

    This public representation includes an access token for authenticated ESI
    requests, but not the refresh token. The access token is sensitive; protect
    the payload from unauthorized disclosure.
    """

    credential_id: str
    character_id: int
    character_name: str
    expires_at: int
    access_token: str
