"""Public application operations for managing EVE authorization."""

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Self
from uuid import UUID

from httpx2 import HTTPError

from pfmsoft.eve_auth_manager.auth import token_tools
from pfmsoft.eve_auth_manager.auth.request_authentication_code import (
    generate_request_params,
)
from pfmsoft.eve_auth_manager.min_seconds import MinSeconds, validate_min_seconds
from pfmsoft.eve_auth_manager.models import (
    AuthCredential,
    AuthorizedCharacter,
    AuthorizedDict,
    EsiAppCredential,
)
from pfmsoft.eve_auth_manager.protocols import (
    AuthManagerError,
    CharacterIdentityMismatchError,
)
from pfmsoft.eve_auth_manager.settings import EVE_AUTH_IDENTITY, EveAuthManagerSettings
from pfmsoft.eve_auth_manager.snippets.user_agent import (
    HostIdentity,
    build_user_agent,
)
from pfmsoft.eve_auth_manager.sqlite.manager import SqliteAuthManager


class AuthorizationCodeNotReceivedError(AuthManagerError):
    """Raised when an authorization callback returns no code."""


class AuthorizationCallbackError(AuthManagerError):
    """Raised when the OAuth callback server cannot complete the authorization."""


class CharacterAttributesRequestError(AuthManagerError):
    """Raised when an ESI character attributes request cannot be completed."""


@dataclass(slots=True, frozen=True, kw_only=True)
class CredentialIdentity:
    """Identity of an added or removed credential."""

    credential_id: UUID
    credential_name: str


@dataclass(slots=True, frozen=True, kw_only=True)
class CharacterIdentity:
    """Identity of an authorized or revoked character."""

    character_id: int
    character_name: str


@dataclass(slots=True, frozen=True, kw_only=True)
class CharacterAuthorizationResult:
    """Identity and outcome of a character authorization."""

    credential_id: UUID
    character_id: int
    character_name: str
    already_authorized: bool


class EveAuthManager:
    """High-level authorization service owning a SQLite auth manager."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        host_identity: Sequence[HostIdentity] | None = None,
    ) -> None:
        """Create a service for the given SQLite database path.

        Args:
            database_path: Path to the SQLite auth database. The database is an
                unencrypted plaintext secret store; the caller is responsible
                for securing its parent directory and file permissions.
            host_identity: Optional narrow-to-broad host identity chain.

        Notes:
            Eve Auth Manager does not encrypt the database or change permissions
            on caller-owned directories or existing files. This preserves the
            host application's filesystem policy, especially when embedded.
            Refresh operations are coordinated only within one Python process.
            A host must externally serialize overlapping refreshes from
            multiple processes that share this database.
        """
        if host_identity is not None and not host_identity:
            raise ValueError(
                "The host identity chain must include a primary application."
            )
        self._user_agent = build_user_agent([*(host_identity or ()), EVE_AUTH_IDENTITY])
        if host_identity is None:
            self._manager = SqliteAuthManager(database_path)
        else:
            self._manager = SqliteAuthManager(
                database_path, host_identity=host_identity
            )

    def __enter__(self) -> Self:
        """Open the database and OAuth resources.

        A missing database is created. If cached OAuth metadata is missing or
        stale, this contacts EVE SSO and may fail before the context is entered.
        """
        self._manager.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the database and OAuth resources."""
        self._manager.__exit__(exc_type, exc_value, traceback)

    def add_credential(self, credential: EsiAppCredential) -> CredentialIdentity:
        """Store an ESI application credential and return its identity.

        Raises:
            sqlite3.IntegrityError: If the credential name or client ID is
                already stored.
        """
        credential_id, credential_name = next(
            iter(self._manager.add_credential(credential).items())
        )
        return CredentialIdentity(
            credential_id=credential_id, credential_name=credential_name
        )

    def get_credential(
        self, *, credential_id: UUID | None = None, credential_name: str | None = None
    ) -> AuthCredential:
        """Retrieve a credential by ID or name, preferring ID if both are supplied.

        Raises:
            ValueError: If no credential selector is provided.
            CredentialNotFoundError: If the selected credential is not found.
        """
        if credential_id is None and credential_name is None:
            raise ValueError("A credential ID or name is required.")
        return self._manager.get_credential(
            credential_id=credential_id, credential_name=credential_name
        )

    def list_credentials(self) -> list[AuthCredential]:
        """Return all stored application credentials."""
        return self._manager.get_all_credentials()

    def count_authorized_characters(self, *, credential_id: UUID) -> int:
        """Count authorized characters associated with a credential.

        Raises:
            CredentialNotFoundError: If the credential is not found.
        """
        return len(self._manager.get_all_character_ids(credential_id))

    def remove_credential(self, *, credential_id: UUID) -> CredentialIdentity:
        """Remove a credential and revoke its associated character tokens.

        If revocation fails, the credential remains, but earlier characters
        may already have been revoked and removed locally. The failed request
        may also have revoked its token remotely.

        Raises:
            CredentialNotFoundError: If the credential is not found.
            TokenRevocationError: If a token revocation request fails.
        """
        removed_id, credential_name = next(
            iter(self._manager.remove_credential(credential_id).items())
        )
        return CredentialIdentity(
            credential_id=removed_id, credential_name=credential_name
        )

    def get_character(
        self, *, credential_id: UUID, character_id: int
    ) -> AuthorizedCharacter:
        """Return one authorized character, including its stored token.

        Raises:
            CredentialNotFoundError: If the credential is not found.
            CharacterNotFoundError: If the character is not found.
        """
        return self._manager.get_character(credential_id, character_id)

    def list_characters(self, *, credential_id: UUID) -> list[AuthorizedCharacter]:
        """Return authorized characters and their stored tokens for a credential.

        Raises:
            CredentialNotFoundError: If the credential is not found.
        """
        return self._manager.get_all_characters(credential_id)

    def list_character_identities(
        self, *, credential_id: UUID
    ) -> list[CharacterIdentity]:
        """Return authorized character identities without their tokens.

        Raises:
            CredentialNotFoundError: If the credential is not found.
        """
        return [
            CharacterIdentity(character_id=character_id, character_name=name)
            for character_id, name in self._manager.get_all_character_ids(
                credential_id
            ).items()
        ]

    def refresh_character(
        self, *, credential_id: UUID, character_id: int, min_seconds: MinSeconds = 300
    ) -> AuthorizedCharacter:
        """Refresh one character if its remaining token lifetime is too short.

        A failed request or later validation or storage error may occur after
        the provider rotates the refresh token, leaving the stored token unusable.

        Args:
            credential_id: Credential associated with the character.
            character_id: Character to refresh.
            min_seconds: Refresh below this remaining lifetime. Use `-1` to
                force refresh, or an integer from `0` through `1200`.

        Returns:
            The refreshed character, or the unchanged character if its token
            has enough lifetime remaining. A concurrently refreshed token may
            also be returned without making another request.

        Raises:
            ValueError: If `min_seconds` is invalid.
            CredentialNotFoundError: If the credential is not found.
            CharacterNotFoundError: If the character is not found.
            TokenRefreshError: If the token refresh request fails.
            DecodeTokenError: If the refreshed token cannot be validated.
            CharacterIdentityMismatchError: If the token identifies another character.
        """
        validate_min_seconds(min_seconds)
        return self._manager.refresh_character(
            credential_id, character_id, min_seconds=min_seconds
        )

    def refresh_characters(
        self,
        *,
        credential_id: UUID,
        character_ids: set[int] | None = None,
        min_seconds: MinSeconds = 300,
    ) -> list[AuthorizedCharacter]:
        """Refresh selected characters, or all when `character_ids` is None.

        An empty set selects no characters. Characters with enough remaining
        token lifetime are returned unchanged. Earlier refreshes may already
        be persisted if a later refresh fails. A failed refresh may also have
        rotated its token remotely without storing the replacement locally.

        Args:
            credential_id: Credential associated with the characters.
            character_ids: Character IDs to select, or None to select all.
            min_seconds: Refresh below this remaining lifetime. Use `-1` to
                force refresh, or an integer from `0` through `1200`.

        Returns:
            The selected characters with refreshed or unchanged token state.
            A concurrently refreshed token may be returned without another request.

        Raises:
            ValueError: If `min_seconds` is invalid.
            CredentialNotFoundError: If the credential is not found.
            CharactersNotFoundError: If any requested character ID is missing.
            TokenRefreshError: If a token refresh request fails.
            DecodeTokenError: If a refreshed token cannot be validated.
            CharacterIdentityMismatchError: If a token identifies another character.
        """
        validate_min_seconds(min_seconds)
        return self._manager.refresh_characters(
            credential_id, character_ids=character_ids, min_seconds=min_seconds
        )

    def revoke_characters(
        self, *, credential_id: UUID, character_ids: set[int] | None = None
    ) -> list[CharacterIdentity]:
        """Revoke selected characters, or all when `character_ids` is None.

        An empty set selects no characters. If a revocation fails, earlier
        characters may already have been revoked and removed locally. The
        failed request may also have revoked its token remotely.

        Raises:
            CredentialNotFoundError: If the credential is not found.
            CharactersNotFoundError: If any requested character ID is missing.
            TokenRevocationError: If a token revocation request fails.
        """
        revoked = self._manager.revoke_characters(credential_id, character_ids)
        return [
            CharacterIdentity(character_id=character_id, character_name=name)
            for character_id, name in revoked.items()
        ]

    def authorize_character(
        self,
        *,
        character_id: int,
        get_authorization_code: Callable[[str, str, str], str],
        credential_id: UUID | None = None,
        credential_name: str | None = None,
    ) -> CharacterAuthorizationResult:
        """Authorize and persist a character with a caller-provided code callback.

        If the character is already authorized for the credential, return its
        existing identity without calling the callback or exchanging a token.
        Exceptions raised by the callback propagate to the caller.

        After token issuance, validation, identity, or storage failures may
        leave an authorization active remotely without a local record. This
        method does not revoke the newly issued token on those failures.

        Args:
            character_id: Expected character ID from the validated token.
            get_authorization_code: Called with the authorization URL, registered
                callback URL, and expected OAuth state; returns an authorization code.
                The caller is responsible for validating the callback state.
            credential_id: Credential ID, taking precedence over credential_name.
            credential_name: Credential name when credential_id is not provided.

        Returns:
            Character identity and whether it was already authorized.

        Raises:
            ValueError: If no credential selector is provided.
            CredentialNotFoundError: If the selected credential is not found.
            AuthorizationCodeNotReceivedError: If the callback returns no code.
            NewTokenRequestError: If the token exchange fails.
            DecodeTokenError: If the returned token cannot be validated.
            CharacterIdentityMismatchError: If the token identifies another character.
        """
        credential = self.get_credential(
            credential_id=credential_id, credential_name=credential_name
        )

        existing = self._manager.get_all_character_ids(credential.credential_id)
        if character_id in existing:
            return CharacterAuthorizationResult(
                credential_id=credential.credential_id,
                character_id=character_id,
                character_name=existing[character_id],
                already_authorized=True,
            )

        metadata = self._manager.oauth_metadata
        request = generate_request_params(
            client_id=credential.clientId,
            callback_url=credential.callbackUrl,
            authorization_endpoint=metadata.authorization_endpoint,
            scopes=credential.scopes,
        )
        code = get_authorization_code(
            request.redirect_url, credential.callbackUrl, request.state
        )
        if not code:
            raise AuthorizationCodeNotReceivedError("No authorization code received.")
        token = token_tools.request_new_token(
            session=self._manager.session,
            client_id=credential.clientId,
            authorization_code=code,
            code_verifier=request.code_verifier,
            oauth_metadata=metadata,
            user_agent=self._user_agent,
        )
        validated = token_tools.validate_token(
            access_token=token.access_token,
            jwks_client=self._manager.jwks_client,
            oauth_metadata=metadata,
        )
        character = token_tools.create_character_token(
            credential_id=credential.credential_id,
            oauth_token=token,
            validated_token=validated,
        )
        if character.character_id != character_id:
            raise CharacterIdentityMismatchError(
                f"Received token for character ID {character.character_id}, "
                f"but expected {character_id}."
            )
        self._manager.add_character(
            credential_id=credential.credential_id, character=character
        )
        return CharacterAuthorizationResult(
            credential_id=credential.credential_id,
            character_id=character.character_id,
            character_name=character.character_name,
            already_authorized=False,
        )

    def get_authorization_payload(
        self,
        *,
        character_id: int,
        credential_id: UUID | None = None,
        credential_name: str | None = None,
        min_seconds: MinSeconds = 300,
    ) -> AuthorizedDict:
        """Return a current access-token payload for an authorized character.

        See `refresh_character` for possible effects of a failed refresh.

        Args:
            character_id: Character whose access token is required.
            credential_id: Credential ID, taking precedence over credential_name.
            credential_name: Credential name when credential_id is not provided.
            min_seconds: Refresh below this remaining lifetime. Use `-1` to
                force refresh, or an integer from `0` through `1200`.

        Returns:
            A payload containing the sensitive access token but no refresh token.

        Raises:
            ValueError: If no credential selector is provided or `min_seconds`
                is invalid.
            CredentialNotFoundError: If the selected credential is not found.
            CharacterNotFoundError: If the character is not found.
            TokenRefreshError: If the token refresh request fails.
            DecodeTokenError: If the refreshed token cannot be validated.
            CharacterIdentityMismatchError: If the refreshed token identifies a
                different character.
        """
        validate_min_seconds(min_seconds)
        credential = self.get_credential(
            credential_id=credential_id, credential_name=credential_name
        )
        character = self._manager.refresh_character(
            credential_id=credential.credential_id,
            character_id=character_id,
            min_seconds=min_seconds,
        )
        return AuthorizedDict(
            credential_id=str(character.credential_id),
            character_id=character.character_id,
            character_name=character.character_name,
            access_token=character.oauth_token.access_token,
            expires_at=character.expires_at,
        )

    def get_character_attributes(
        self,
        *,
        character_id: int,
        credential_id: UUID | None = None,
        credential_name: str | None = None,
        min_seconds: MinSeconds = 300,
    ) -> dict[str, object]:
        """Fetch ESI character attributes, refreshing the token if needed.

        The character must have been authorized with `esi-skills.read_skills.v1`.
        See `refresh_character` for possible effects of a failed refresh.

        Args:
            character_id: EVE character whose attributes should be fetched.
            credential_id: Credential ID, taking precedence over credential_name.
            credential_name: Credential name when credential_id is not provided.
            min_seconds: Refresh below this remaining lifetime. Use `-1` to
                force refresh, or an integer from `0` through `1200`.

        Returns:
            The JSON object returned by the ESI character attributes endpoint.

        Raises:
            ValueError: If no credential selector is provided or `min_seconds`
                is invalid.
            CredentialNotFoundError: If the selected credential is not found.
            CharacterNotFoundError: If the character is not found.
            CharacterAttributesRequestError: If ESI rejects or returns invalid data.
            TokenRefreshError: If the access token cannot be refreshed.
            DecodeTokenError: If the refreshed token cannot be validated.
            CharacterIdentityMismatchError: If the refreshed token identifies a
                different character.
        """
        validate_min_seconds(min_seconds)
        credential = self.get_credential(
            credential_id=credential_id, credential_name=credential_name
        )
        character = self._manager.refresh_character(
            credential_id=credential.credential_id,
            character_id=character_id,
            min_seconds=min_seconds,
        )
        url = (
            f"https://esi.evetech.net/characters/{character_id}/attributes/"
            "?datasource=tranquility"
        )
        headers = {
            "Authorization": f"Bearer {character.oauth_token.access_token}",
            "User-Agent": self._user_agent,
        }
        try:
            response = self._manager.session.get(url, headers=headers)
            response.raise_for_status()
            result = response.json()
        except HTTPError as exc:
            raise CharacterAttributesRequestError(
                "ESI character attributes request failed."
            ) from exc
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            raise CharacterAttributesRequestError(
                "ESI character attributes returned invalid JSON."
            ) from exc
        if not isinstance(result, dict):
            raise CharacterAttributesRequestError(
                "ESI character attributes returned an invalid response."
            )
        return result


def create_eve_auth_manager(
    settings: EveAuthManagerSettings,
    *,
    host_identity: Sequence[HostIdentity] | None = None,
) -> EveAuthManager:
    """Create Eve Auth Manager from a resolved settings snapshot.

    Args:
        settings: Resolved runtime settings used to locate authorization storage.
        host_identity: Optional narrow-to-broad host identity chain.

    Returns:
        An Eve Auth Manager using the settings snapshot.

    Notes:
        This function does not resolve or initialize settings and does not open
        the authorization database. Those lifecycle steps remain caller-owned
        through `get_settings()`, `initialize_app()`, and context entry.
    """
    if host_identity is None:
        return EveAuthManager(settings.authorization_database_path)
    return EveAuthManager(
        settings.authorization_database_path,
        host_identity=host_identity,
    )
