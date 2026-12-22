"""SQLite-backed auth manager for credentials, characters, and OAuth metadata."""

import sqlite3
from collections.abc import Sequence
from contextlib import ExitStack
from pathlib import Path
from threading import Lock
from types import TracebackType
from typing import Self
from uuid import UUID, uuid5

from httpx2 import Client
from jwt.jwks_client import PyJWKClient
from whenever import Instant

from pfmsoft.eve_auth_manager.auth import token_tools
from pfmsoft.eve_auth_manager.helpers.http_session import config_http_client
from pfmsoft.eve_auth_manager.helpers.sqlite_connection import (
    create_read_write_connection,
)
from pfmsoft.eve_auth_manager.min_seconds import MinSeconds, validate_min_seconds
from pfmsoft.eve_auth_manager.models import (
    AuthCredential,
    AuthorizedCharacter,
    EsiAppCredential,
    OAuthMetadataTimestamped,
)
from pfmsoft.eve_auth_manager.protocols import (
    AuthManagerProtocol,
    CharacterIdentityMismatchError,
    CharacterNotFoundError,
    CharactersNotFoundError,
    CredentialNotFoundError,
)
from pfmsoft.eve_auth_manager.settings import (
    APP_NAMESPACE,
    AUDIENCE,
    EVE_AUTH_IDENTITY,
    OAUTH_METADATA_URL,
)
from pfmsoft.eve_auth_manager.snippets.user_agent import (
    HostIdentity,
    build_user_agent,
)
from pfmsoft.eve_auth_manager.sqlite import query_helpers as query

_refresh_locks_guard = Lock()
_refresh_locks: dict[tuple[Path, UUID, int], Lock] = {}


def _get_refresh_lock(db_path: Path, credential_id: UUID, character_id: int) -> Lock:
    """Return the shared in-process lock for one stored character."""
    key = (db_path.resolve(), credential_id, character_id)
    with _refresh_locks_guard:
        if key not in _refresh_locks:
            _refresh_locks[key] = Lock()
        return _refresh_locks[key]


class SqliteAuthManager(AuthManagerProtocol):
    """SQLite-backed implementation of the auth manager protocol."""

    def __init__(
        self,
        db_path: str | Path,
        oauth_metadata_timeout: int = 604_800,
        *,
        host_identity: Sequence[HostIdentity] | None = None,
    ) -> None:
        """Initialize the auth manager with the SQLite database path.

        Args:
            db_path: Path to the SQLite database file. The database stores
                credentials and OAuth tokens as plaintext; the caller is
                responsible for securing its parent directory and file
                permissions.
            oauth_metadata_timeout: Timeout for OAuth metadata in seconds. default is
                604,800 seconds (7 days).
            host_identity: Optional narrow-to-broad host identity chain.

        Notes:
            The manager does not encrypt the database or change permissions on
            caller-owned directories or existing files. Database backups and
            copies require equivalent protection.
            Token-refresh locks are process-local. SQLite protects the final
            persisted update, but multiple processes can still submit the same
            rotating refresh token concurrently; hosts must serialize such
            operations externally.
        """
        self._db_path = Path(db_path)
        self._oauth_metadata_timeout = oauth_metadata_timeout
        if host_identity is not None and not host_identity:
            raise ValueError(
                "The host identity chain must include a primary application."
            )
        self._user_agent = build_user_agent([*(host_identity or ()), EVE_AUTH_IDENTITY])
        self._sqlite_connection: sqlite3.Connection | None = None
        self._session: Client | None = None
        self._oauth_metadata: OAuthMetadataTimestamped | None = None
        self._jwks_client: PyJWKClient | None = None

    def __enter__(self) -> Self:
        """Enter the context manager.

        Opens a read/write SQLite connection, creating the database if needed,
        and configures the HTTP client and JWKS state. Missing or stale OAuth
        metadata is fetched from EVE SSO; that request can fail after database
        creation and prevent context entry.

        Returns:
            The initialized manager instance.
        """
        with ExitStack() as stack:
            self._sqlite_connection = create_read_write_connection(
                self._db_path, init_sql=query.load_table_definitions()
            )
            stack.callback(self._sqlite_connection.close)
            self._session = config_http_client(user_agent=self._user_agent)
            stack.callback(self._session.close)
            self._ensure_oauth_metadata()
            stack.pop_all()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Exit the context manager.

        Ensures managed SQLite and HTTP client resources are closed.

        Args:
            exc_type: Exception type raised in the context body, if any.
            exc_value: Exception instance raised in the context body, if any.
            traceback: Traceback associated with the raised exception, if any.
        """
        if self._sqlite_connection:
            self._sqlite_connection.close()
        if self._session:
            self._session.close()

    def _fetch_oauth_metadata(self) -> OAuthMetadataTimestamped:
        """Fetch OAuth metadata using the configured HTTP client.

        Returns:
            OAuthMetadataTimestamped containing the fetched metadata and its
            retrieval timestamp.

        Raises:
            RuntimeError: If the manager has not initialized its HTTP client
                session.
        """
        if self._session is None:
            raise RuntimeError(
                "HTTP client session is not initialized. Use the context manager."
            )
        session = self._session_check()
        response = session.get(
            OAUTH_METADATA_URL, headers={"User-Agent": self._user_agent}
        )
        response.raise_for_status()
        metadata = response.json()
        return OAuthMetadataTimestamped(
            metadata=metadata, timestamp=Instant.now().timestamp()
        )

    def _ensure_oauth_metadata(self) -> None:
        """Ensure that OAuth metadata is loaded and the JWKS client is initialized.

        Must be called after the SQLite connection is established, and the HTTP client
        session is configured.
        """
        with self._connection_check() as conn:
            needs_refresh: bool = False
            self._oauth_metadata = query.query_oauth_metadata(conn)
            if self._oauth_metadata is None:
                needs_refresh = True
            if self._oauth_metadata is not None:
                cache_age = Instant.now().timestamp() - self._oauth_metadata.timestamp
                if cache_age > self._oauth_metadata_timeout:
                    needs_refresh = True
            if needs_refresh:
                self._oauth_metadata = self._fetch_oauth_metadata()
                query.write_oauth_metadata(conn, oauth_metadata=self._oauth_metadata)
        if self._oauth_metadata is None:
            raise RuntimeError("Failed to load OAuth metadata.")
        self._jwks_client = PyJWKClient(
            self._oauth_metadata.jwks_uri, headers={"User-Agent": self._user_agent}
        )

    def _connection_check(self) -> sqlite3.Connection:
        """Return the active SQLite connection after verifying initialization.

        Returns:
            The active SQLite connection.
        """
        if not self._sqlite_connection:
            raise RuntimeError("SQLite connection is not initialized.")
        return self._sqlite_connection

    def _session_check(self) -> Client:
        """Return the active HTTP client session after verifying initialization.

        Returns:
            The active HTTP client session.
        """
        if not self._session:
            raise RuntimeError("HTTP client session is not initialized.")
        return self._session

    def _oauth_metadata_check(self) -> OAuthMetadataTimestamped:
        """Return cached OAuth metadata after verifying it is loaded.

        Returns:
            The active OAuthMetadataTimestamped object.
        """
        if not self._oauth_metadata:
            raise RuntimeError("OAuth metadata is not loaded.")
        return self._oauth_metadata

    def _jwks_client_check(self) -> PyJWKClient:
        """Return the active JWKS client after verifying initialization.

        Returns:
            The active PyJWKClient instance.
        """
        if not self._jwks_client:
            raise RuntimeError("JWKS client is not initialized.")
        return self._jwks_client

    def get_credential(
        self, *, credential_id: UUID | None = None, credential_name: str | None = None
    ) -> AuthCredential:
        """Get the credential for the given ID or name.

        Either `credential_id` or `credential_name` must be provided. If both are
        provided, `credential_id` takes precedence.

        Args:
            credential_id: The ID of the credential to retrieve.
            credential_name: The name of the credential to retrieve.

        Returns:
            The AuthCredential object if found.

        Raises:
            ValueError: If no credential selector is provided.
            CredentialNotFoundError: If the credential with the given ID or name is
                not found.
        """
        with self._connection_check() as conn:
            if credential_id is not None:
                credential = query.query_credential(conn, credential_id=credential_id)
                if credential is None:
                    raise CredentialNotFoundError(credential_id=credential_id)
                return credential
            elif credential_name is not None:
                credential = query.query_credential_by_name(
                    conn, credential_name=credential_name
                )
                if credential is None:
                    raise CredentialNotFoundError(credential_name=credential_name)
                return credential
            else:
                raise ValueError(
                    "Either credential_id or credential_name must be provided."
                )

    def get_all_credentials(self) -> list[AuthCredential]:
        """Get all stored credentials.

        Returns:
            A list of all AuthCredential objects.
        """
        with self._connection_check() as conn:
            return query.query_credentials(conn)

    def add_credential(self, credential: EsiAppCredential) -> dict[UUID, str]:
        """Save the given credential and return its ID.

        Args:
            credential: The EsiAppCredential object to save.

        Returns:
            A dictionary mapping the UUID to the name of the saved credential.

        Raises:
            sqlite3.IntegrityError: If the credential name or client ID is
                already stored.
        """
        credential_id = uuid5(namespace=APP_NAMESPACE, name=str(credential.clientId))
        with self._connection_check() as conn:
            auth_credential = AuthCredential(
                credential_id=credential_id,
                name=credential.name,
                description=credential.description,
                clientId=credential.clientId,
                clientSecret=credential.clientSecret,
                callbackUrl=credential.callbackUrl,
                scopes=credential.scopes,
                created_at=Instant.now().timestamp(),
            )
            query.write_credentials(conn, credentials=auth_credential)
            return {auth_credential.credential_id: auth_credential.name}

    def remove_credential(
        self,
        credential_id: UUID,
    ) -> dict[UUID, str]:
        """Remove the credential for the given ID.

        Also revokes all associated character tokens. If revocation fails,
        earlier characters may already be revoked and removed locally while
        the credential remains. The failed request may also have revoked its
        token remotely.

        Args:
            credential_id: The ID of the credential to remove.

        Returns:
            A dictionary mapping the removed credential ID to its name.

        Raises:
            CredentialNotFoundError: If the credential with the given ID is
                not found.
            TokenRevocationError: If a token revocation request fails.
        """
        with self._connection_check() as conn:
            credential = query.query_credential(conn, credential_id=credential_id)
            if credential is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            characters = query.query_authorized_characters(
                conn, credential_id=credential_id
            )
            character_ids = [char.character_id for char in characters]
            if character_ids:
                self.revoke_characters(
                    credential_id=credential_id, character_ids=set(character_ids)
                )
            query.delete_credentials(conn, credential_id=credential_id)
            return {credential.credential_id: credential.name}

    def get_character(
        self, credential_id: UUID, character_id: int
    ) -> AuthorizedCharacter:
        """Get the authorized character for the given character ID.

        Args:
            credential_id: The ID of the credential.
            character_id: The ID of the character to retrieve.

        Returns:
            The AuthorizedCharacter object if found.

        Raises:
            CharacterNotFoundError: If the character with the given ID is not
                found.
            CredentialNotFoundError: If the credential with the given ID is
                not found.
        """
        with self._connection_check() as conn:
            credential = query.query_credential(conn, credential_id=credential_id)
            if credential is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            character = query.query_authorized_character(
                conn, credential_id=credential_id, character_id=character_id
            )
            if character is None:
                raise CharacterNotFoundError(
                    credential_id=credential_id, character_id=character_id
                )
            return character

    def add_character(
        self, credential_id: UUID, character: AuthorizedCharacter
    ) -> dict[int, str]:
        """Add or replace an authorized character for a credential.

        An existing authorization for the same credential and character is
        replaced, including its stored token.

        Args:
            credential_id: The ID of the credential.
            character: The character to store; its credential ID must match
                `credential_id`.

        Returns:
            A dictionary mapping character_id to name for the added character.

        Raises:
            CredentialNotFoundError: If the credential with the given ID is
                not found.
            ValueError: If the character belongs to a different credential.
        """
        with self._connection_check() as conn:
            credential = query.query_credential(conn, credential_id=credential_id)
            if credential is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            if character.credential_id != credential_id:
                raise ValueError("Character credential ID must match credential_id.")
            query.write_authorized_character(conn, character=character)
            return {character.character_id: character.character_name}

    def revoke_character(
        self, credential_id: UUID, character_id: int
    ) -> dict[int, str]:
        """Revoke the authorized character for the given character ID.

        Also removes the character from the database.

        Args:
            credential_id: The ID of the credential.
            character_id: The ID of the character to revoke.

        Returns:
            A dictionary mapping the revoked character_id to its name.

        Raises:
            CredentialNotFoundError: If the credential with the given ID is
                not found.
            CharacterNotFoundError: If the character with the given ID is not
                found.
            TokenRevocationError: If the revocation request fails; the token
                may still have been revoked remotely.
        """
        with self._connection_check() as conn:
            credential = query.query_credential(conn, credential_id=credential_id)
            if credential is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            character = query.query_authorized_character(
                conn, credential_id=credential_id, character_id=character_id
            )
            if character is None:
                raise CharacterNotFoundError(
                    credential_id=credential_id, character_id=character_id
                )
            session = self._session_check()
            oauth_metadata = self._oauth_metadata_check()
            token_tools.revoke_refresh_token(
                session=session,
                refresh_token=character.oauth_token.refresh_token,
                client_id=credential.clientId,
                oauth_metadata=oauth_metadata,
                user_agent=self._user_agent,
            )
            query.delete_authorized_character(
                conn, credential_id=credential_id, character_id=character_id
            )
            return {character.character_id: character.character_name}

    def revoke_characters(
        self, credential_id: UUID, character_ids: set[int] | None = None
    ) -> dict[int, str]:
        """Revoke authorized characters for the given credential.

        Also removes the characters from the database. If character_ids is
        None, revoke all authorized characters associated with the
        credential; an empty set selects none. If a revocation fails, earlier
        characters may already be revoked and removed locally. The failed
        request may also have revoked its token remotely.

        Args:
            credential_id: The ID of the credential.
            character_ids: The IDs of the characters to revoke. If None,
                revoke all characters for the credential.

        Returns:
            A dictionary mapping each revoked character ID to its name.

        Raises:
            CredentialNotFoundError: If the credential with the given ID is not found.
            CharactersNotFoundError: If any requested character IDs are not
                found.
            TokenRevocationError: If a token revocation request fails.
        """
        with self._connection_check() as conn:
            credential = query.query_credential(conn, credential_id=credential_id)
            if credential is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            characters = query.query_authorized_characters(
                conn, credential_id=credential_id
            )
            # If character_ids is provided, filter the characters to only those specified.
            if character_ids is not None:
                available_character_ids = {char.character_id for char in characters}
                missing_character_ids = character_ids - available_character_ids
                # If any of the specified character IDs are not found, raise an error.
                if missing_character_ids:
                    raise CharactersNotFoundError(
                        credential_id=credential_id, character_ids=missing_character_ids
                    )
                characters = [
                    char for char in characters if char.character_id in character_ids
                ]
            session = self._session_check()
            oauth_metadata = self._oauth_metadata_check()
            revoked_characters: dict[int, str] = {}
            for character in characters:
                token_tools.revoke_refresh_token(
                    session=session,
                    refresh_token=character.oauth_token.refresh_token,
                    client_id=credential.clientId,
                    oauth_metadata=oauth_metadata,
                    user_agent=self._user_agent,
                )
                query.delete_authorized_character(
                    conn,
                    credential_id=credential_id,
                    character_id=character.character_id,
                )
                revoked_characters[character.character_id] = character.character_name
            return revoked_characters

    def get_all_characters(self, credential_id: UUID) -> list[AuthorizedCharacter]:
        """Get all authorized characters for the given credential ID.

        Args:
            credential_id: The ID of the credential.

        Returns:
            A list of all AuthorizedCharacter objects.

        Raises:
            CredentialNotFoundError: If the credential with the given ID is
                not found.
        """
        with self._connection_check() as conn:
            credential = query.query_credential(conn, credential_id=credential_id)
            if credential is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            return query.query_authorized_characters(conn, credential_id=credential_id)

    def get_all_character_ids(self, credential_id: UUID) -> dict[int, str]:
        """Get all authorized character IDs for the given credential ID.

        Args:
            credential_id: The ID of the credential.

        Returns:
            A dictionary mapping the character_id to the name of all characters.

        Raises:
            CredentialNotFoundError: If the credential with the given ID is
                not found.
        """
        with self._connection_check() as conn:
            credential = query.query_credential(conn, credential_id=credential_id)
            if credential is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            characters = query.query_authorized_characters(
                conn, credential_id=credential_id
            )
            return {char.character_id: char.character_name for char in characters}

    def refresh_character(
        self,
        credential_id: UUID,
        character_id: int,
        *,
        min_seconds: MinSeconds = 300,
    ) -> AuthorizedCharacter:
        """Refresh the authorized character for the given character ID.

        If the token is not close enough to expiration, the existing
        AuthorizedCharacter is returned unchanged. A concurrently refreshed
        token may also be returned without making another request. A failed
        request or later validation or storage error may occur after the
        provider rotates the refresh token, leaving the stored token unusable.

        Args:
            credential_id: The ID of the credential.
            character_id: The ID of the character to refresh.
            min_seconds: Refresh below this remaining lifetime. Use `-1` to
                force refresh, or an integer from `0` through `1200`.

        Returns:
            The refreshed or unchanged AuthorizedCharacter object.

        Raises:
            CredentialNotFoundError: If the credential with the given ID is not found.
            CharacterNotFoundError: If the character with the given ID is not found.
            ValueError: If `min_seconds` is invalid.
            TokenRefreshError: If the token refresh request fails.
            DecodeTokenError: If the refreshed token cannot be validated.
            CharacterIdentityMismatchError: If the refreshed token identifies a
                different character.
        """
        validate_min_seconds(min_seconds)
        with self._connection_check() as conn:
            if query.query_credential(conn, credential_id=credential_id) is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            observed_character = self._get_refresh_character(
                conn, credential_id=credential_id, character_id=character_id
            )
        with (
            _get_refresh_lock(self._db_path, credential_id, character_id),
            self._connection_check() as conn,
        ):
            credential = query.query_credential(conn, credential_id=credential_id)
            if credential is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            return self._refresh_character_locked(
                conn,
                credential=credential,
                credential_id=credential_id,
                character_id=character_id,
                min_seconds=min_seconds,
                observed_character=observed_character,
            )

    @staticmethod
    def _get_refresh_character(
        conn: sqlite3.Connection, *, credential_id: UUID, character_id: int
    ) -> AuthorizedCharacter:
        """Return a stored character or raise its domain-specific not-found error."""
        character = query.query_authorized_character(
            conn, credential_id=credential_id, character_id=character_id
        )
        if character is None:
            raise CharacterNotFoundError(
                credential_id=credential_id, character_id=character_id
            )
        return character

    def _refresh_character_locked(
        self,
        conn: sqlite3.Connection,
        *,
        credential: AuthCredential,
        credential_id: UUID,
        character_id: int,
        min_seconds: MinSeconds,
        observed_character: AuthorizedCharacter,
    ) -> AuthorizedCharacter:
        """Refresh from the latest stored state while holding its refresh lock."""
        character = self._get_refresh_character(
            conn, credential_id=credential_id, character_id=character_id
        )
        if character.oauth_token != observed_character.oauth_token:
            return character
        if min_seconds != -1 and character.expires_in >= min_seconds:
            return character

        session = self._session_check()
        oauth_metadata = self._oauth_metadata_check()
        refreshed_token = token_tools.refresh_existing_token(
            session=session,
            refresh_token=character.oauth_token.refresh_token,
            client_id=credential.clientId,
            oauth_metadata=oauth_metadata,
            user_agent=self._user_agent,
        )
        validated_token = token_tools.validate_token(
            access_token=refreshed_token.access_token,
            audience=AUDIENCE,
            jwks_client=self._jwks_client_check(),
            oauth_metadata=oauth_metadata,
        )
        if validated_token.character_id != character.character_id:
            raise CharacterIdentityMismatchError(
                f"Received token for character ID {validated_token.character_id}, "
                f"but expected {character.character_id}."
            )
        updated_character = token_tools.create_character_token(
            credential_id=credential_id,
            oauth_token=refreshed_token,
            validated_token=validated_token,
        )
        if query.write_authorized_character_if_token_matches(
            conn, character=updated_character, expected_character=character
        ):
            return updated_character
        return self._get_refresh_character(
            conn, credential_id=credential_id, character_id=character_id
        )

    def refresh_characters(
        self,
        credential_id: UUID,
        character_ids: set[int] | None = None,
        *,
        min_seconds: MinSeconds = 300,
    ) -> list[AuthorizedCharacter]:
        """Refresh authorized characters for the given credential ID.

        If character_ids is None, refresh all authorized characters
        associated with the credential; an empty set selects none. Characters
        that are not close enough to expiration are returned unchanged. A
        concurrently refreshed token may also be returned without another
        request. If a later refresh fails, earlier refreshes may already have
        been persisted. The failed refresh may also have rotated its token
        remotely without storing the replacement locally.

        Args:
            credential_id: The ID of the credential.
            character_ids: The IDs of the characters to refresh. If None,
                refresh all characters.
            min_seconds: Refresh below this remaining lifetime. Use `-1` to
                force refresh, or an integer from `0` through `1200`.

        Returns:
            A list of AuthorizedCharacter objects reflecting refreshed or
            unchanged token state.

        Raises:
            CredentialNotFoundError: If the credential with the given ID is not found.
            CharactersNotFoundError: If any requested character IDs are not
                found.
            ValueError: If `min_seconds` is invalid.
            TokenRefreshError: If a token refresh request fails.
            DecodeTokenError: If a refreshed token cannot be validated.
            CharacterIdentityMismatchError: If a refreshed token identifies a
                different character.
        """
        validate_min_seconds(min_seconds)
        with self._connection_check() as conn:
            if query.query_credential(conn, credential_id=credential_id) is None:
                raise CredentialNotFoundError(credential_id=credential_id)
            characters = query.query_authorized_characters(
                conn, credential_id=credential_id
            )
            # If character_ids is provided, filter the characters to only those specified.
            if character_ids is not None:
                available_character_ids = {char.character_id for char in characters}
                missing_character_ids = character_ids - available_character_ids
                # If any of the specified character IDs are not found, raise an error.
                if missing_character_ids:
                    raise CharactersNotFoundError(
                        credential_id=credential_id, character_ids=missing_character_ids
                    )
                characters = [
                    char for char in characters if char.character_id in character_ids
                ]
            refreshed_characters: list[AuthorizedCharacter] = []
            observed_characters = {char.character_id: char for char in characters}
        for observed_character in observed_characters.values():
            with (
                _get_refresh_lock(
                    self._db_path, credential_id, observed_character.character_id
                ),
                self._connection_check() as conn,
            ):
                credential = query.query_credential(conn, credential_id=credential_id)
                if credential is None:
                    raise CredentialNotFoundError(credential_id=credential_id)
                refreshed_characters.append(
                    self._refresh_character_locked(
                        conn,
                        credential=credential,
                        credential_id=credential_id,
                        character_id=observed_character.character_id,
                        min_seconds=min_seconds,
                        observed_character=observed_character,
                    )
                )
        return refreshed_characters

    @property
    def session(self) -> Client:
        """Get the synchronous HTTP client session.

        Returns:
            The configured Client instance.

        Raises:
            RuntimeError: If the session is not initialized.
        """
        return self._session_check()

    @property
    def oauth_metadata(self) -> OAuthMetadataTimestamped:
        """Get the OAuth metadata.

        Returns:
            The OAuthMetadataTimestamped object.

        Raises:
            RuntimeError: If the OAuth metadata is not loaded.
        """
        return self._oauth_metadata_check()

    @property
    def jwks_client(self) -> PyJWKClient:
        """Get the JWKS client for verifying ESI tokens.

        Returns:
            The configured PyJWKClient instance.

        Raises:
            RuntimeError: If the JWKS client is not initialized.
        """
        return self._jwks_client_check()
