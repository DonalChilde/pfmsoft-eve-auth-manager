"""Tests for the characters revoke CLI command."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import pytest
import typer

import pfmsoft.eve_auth_manager.cli.characters.revoke as revoke_module
import pfmsoft.eve_auth_manager.service as service_module
import pfmsoft.eve_auth_manager.sqlite.manager as sqlite_manager_module
from pfmsoft.eve_auth_manager.cli.characters.revoke import revoke
from pfmsoft.eve_auth_manager.models import (
    AuthorizedCharacter,
    EsiAppCredential,
    OauthToken,
)
from pfmsoft.eve_auth_manager.settings import SETTINGS_KEY, EveAuthManagerSettings
from pfmsoft.eve_auth_manager.sqlite.manager import SqliteAuthManager


def _make_context(tmp_path: Path) -> SimpleNamespace:
    """Build a minimal context object with configured settings."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    return SimpleNamespace(obj={SETTINGS_KEY: settings})


def test_revoke_requires_credential_selector(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Revoke should require either a credential ID or credential name."""
    ctx = _make_context(tmp_path)

    with pytest.raises(typer.Exit) as exc_info:
        revoke(ctx, quiet=True, force=True)  # type: ignore[arg-type]

    assert exc_info.value.exit_code == 1
    assert "Either --credential-id or --credential-name" in capsys.readouterr().err


def test_revoke_keeps_manager_open_until_revocation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Revocation must execute before the database manager is closed."""
    credential_id = UUID("77777777-7777-7777-7777-777777777777")

    class FakeManager:
        active = False

        def __enter__(self) -> "FakeManager":
            self.active = True
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            self.active = False

        def get_credential(
            self, *, credential_id: UUID | None = None, credential_name: str | None = None
        ) -> object:
            return SimpleNamespace(credential_id=credential_id)

        def get_all_character_ids(self, credential_id: UUID) -> dict[int, str]:
            return {7: "Jane Capsuleer"}

        def revoke_characters(
            self, credential_id: UUID, revocation_set: set[int] | None
        ) -> dict[int, str]:
            assert self.active, "manager was closed before revocation"
            return {7: "Jane Capsuleer"}

    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=FakeManager())
    )
    revoke(_make_context(tmp_path), credential_id=credential_id, force=True, quiet=True)  # type: ignore[arg-type]


def test_revoke_rejects_unknown_character_id(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Revoke should fail when asked to revoke an unauthorized character ID."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("66666666-6666-6666-6666-666666666666")

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None = None, credential_name: str | None = None
        ) -> object:
            return SimpleNamespace(credential_id=credential_id)

        def get_all_character_ids(self, requested_id: UUID) -> dict[int, str]:
            assert requested_id == credential_id
            return {7: "Jane Capsuleer"}

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    with pytest.raises(typer.Exit) as exc_info:
        revoke(ctx, credential_id=credential_id, character_id=[99], quiet=True, force=True)  # type: ignore[arg-type]

    assert exc_info.value.exit_code == 1
    assert "Character ID 99 is not authorized" in capsys.readouterr().err


def test_revoke_removes_character_from_real_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """CLI revocation uses a live SQLite connection and persists deletion."""
    monkeypatch.setattr(sqlite_manager_module, "config_http_client", MagicMock())
    monkeypatch.setattr(SqliteAuthManager, "_ensure_oauth_metadata", MagicMock())
    monkeypatch.setattr(SqliteAuthManager, "_oauth_metadata_check", MagicMock())
    revoke_token = MagicMock()
    monkeypatch.setattr(
        sqlite_manager_module.token_tools, "revoke_refresh_token", revoke_token
    )
    credential = EsiAppCredential(
        name="main",
        description="",
        clientId="client",
        clientSecret="secret",
        callbackUrl="http://localhost/callback",
        scopes=[],
    )
    db_path = tmp_path / "auth.db"
    with SqliteAuthManager(db_path) as manager:
        credential_id = next(iter(manager.add_credential(credential)))
        manager.add_character(
            credential_id,
            AuthorizedCharacter(
                credential_id=credential_id,
                character_id=7,
                character_name="Jane Capsuleer",
                expires_at=4600,
                oauth_token=OauthToken(
                    token_data={
                        "access_token": "access-token",
                        "refresh_token": "refresh-token",
                        "expires_in": 1200,
                        "token_type": "Bearer",
                    }
                ),
            ),
        )

    revoke(_make_context(tmp_path), credential_id=credential_id, force=True, quiet=True)  # type: ignore[arg-type]

    revoke_token.assert_called_once()
    assert revoke_token.call_args.kwargs["refresh_token"] == "refresh-token"
    with SqliteAuthManager(db_path) as manager:
        assert manager.get_all_character_ids(credential_id) == {}


def test_revoke_specific_characters_delegates_to_manager(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Revoke should pass the selected character IDs as a set to the manager."""
    ctx = _make_context(tmp_path)
    resolved_cred_id = UUID("77777777-7777-7777-7777-777777777777")
    calls: dict[str, object] = {}

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None = None, credential_name: str | None = None
        ) -> object:
            calls["get_credential"] = {"credential_id": credential_id, "credential_name": credential_name}
            return SimpleNamespace(credential_id=credential_id or resolved_cred_id)

        def get_all_character_ids(self, credential_id: UUID) -> dict[int, str]:
            calls["get_all_character_ids"] = credential_id
            return {7: "Jane Capsuleer", 9: "John Capsuleer"}

        def revoke_characters(
            self, credential_id: UUID, revocation_set: set[int] | None
        ) -> dict[int, str]:
            calls["revoke_characters"] = {
                "credential_id": credential_id,
                "revocation_set": revocation_set,
            }
            return {7: "Jane Capsuleer", 9: "John Capsuleer"}

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    revoke(
        ctx,
        credential_name="main",
        character_id=[7, 9, 9],
        quiet=True,
        force=True,
    )  # type: ignore[arg-type]

    assert calls["get_credential"] == {"credential_id": None, "credential_name": "main"}
    assert calls["get_all_character_ids"] == resolved_cred_id
    assert calls["revoke_characters"] == {
        "credential_id": resolved_cred_id,
        "revocation_set": {7, 9},
    }


def test_revoke_exits_cleanly_when_confirmation_is_declined(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Revoke should exit successfully when the confirmation prompt is declined."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("17171717-1717-1717-1717-171717171717")

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None = None, credential_name: str | None = None
        ) -> object:
            return SimpleNamespace(credential_id=credential_id)

        def get_all_character_ids(self, requested_id: UUID) -> dict[int, str]:
            assert requested_id == credential_id
            return {7: "Jane Capsuleer"}

        def revoke_characters(
            self, credential_id: UUID, revocation_set: set[int] | None
        ) -> dict[int, str]:
            pytest.fail("revoke_characters should not be called")

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(revoke_module.typer, "confirm", lambda *args, **kwargs: False)

    with pytest.raises(typer.Exit) as exc_info:
        revoke(ctx, credential_id=credential_id, quiet=True, force=False)  # type: ignore[arg-type]

    assert exc_info.value.exit_code in (None, 0)


def test_revoke_exits_cleanly_when_manager_returns_no_revocations(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Revoke should exit successfully when there is nothing left to revoke."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("18181818-1818-1818-1818-181818181818")

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None = None, credential_name: str | None = None
        ) -> object:
            return SimpleNamespace(credential_id=credential_id)

        def get_all_character_ids(self, requested_id: UUID) -> dict[int, str]:
            assert requested_id == credential_id
            return {7: "Jane Capsuleer"}

        def revoke_characters(
            self, requested_id: UUID, revocation_set: set[int] | None
        ) -> dict[int, str]:
            assert requested_id == credential_id
            assert revocation_set == {7}
            return {}

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())

    with pytest.raises(typer.Exit) as exc_info:
        revoke(ctx, credential_id=credential_id, character_id=[7], quiet=True, force=True)  # type: ignore[arg-type]

    assert exc_info.value.exit_code == 0


def test_revoke_all_prompts_then_prints_revoked_characters(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Revoke should prompt for all characters and print the revoked list."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("21212121-2121-2121-2121-212121212121")
    printed: list[str] = []
    prompts: list[str] = []

    class FakeConsole:
        def __init__(self, **kwargs: object) -> None:
            return None

        def print(self, message: str) -> None:
            printed.append(message)

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None = None, credential_name: str | None = None
        ) -> object:
            return SimpleNamespace(credential_id=credential_id)

        def get_all_character_ids(self, requested_id: UUID) -> dict[int, str]:
            assert requested_id == credential_id
            return {7: "Jane Capsuleer", 9: "John Capsuleer"}

        def revoke_characters(
            self, requested_id: UUID, revocation_set: set[int] | None
        ) -> dict[int, str]:
            assert requested_id == credential_id
            assert revocation_set is None
            return {7: "Jane Capsuleer", 9: "John Capsuleer"}

    monkeypatch.setattr(revoke_module, "Console", FakeConsole)
    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(
        revoke_module.typer,
        "confirm",
        lambda prompt, abort=True: prompts.append(prompt) or True,
    )

    revoke(ctx, credential_id=credential_id, quiet=False, force=False)  # type: ignore[arg-type]

    assert prompts == [
        "Are you sure you want to revoke all characters? This action cannot be undone.\n- 7 - Jane Capsuleer\n- 9 - John Capsuleer"
    ]
    assert printed == [
        "# Revoked characters:\n",
        "- 7 - Jane Capsuleer",
        "- 9 - John Capsuleer",
    ]


def test_revoke_selected_characters_prompts_with_selected_names(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Revoke should confirm only the selected characters before revoking."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("22222222-2222-2222-2222-222222222222")
    prompts: list[str] = []

    class FakeManager:
        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self, *, credential_id: UUID | None = None, credential_name: str | None = None
        ) -> object:
            return SimpleNamespace(credential_id=credential_id)

        def get_all_character_ids(self, requested_id: UUID) -> dict[int, str]:
            assert requested_id == credential_id
            return {7: "Jane Capsuleer", 9: "John Capsuleer"}

        def revoke_characters(
            self, requested_id: UUID, revocation_set: set[int] | None
        ) -> dict[int, str]:
            assert requested_id == credential_id
            assert revocation_set == {9}
            return {9: "John Capsuleer"}

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(
        revoke_module.typer,
        "confirm",
        lambda prompt, abort=True: prompts.append(prompt) or True,
    )

    revoke(ctx, credential_id=credential_id, character_id=[9], quiet=True, force=False)  # type: ignore[arg-type]

    assert prompts == [
        "Are you sure you want to revoke the following characters? This action cannot be undone.\n- 9 - John Capsuleer"
    ]
