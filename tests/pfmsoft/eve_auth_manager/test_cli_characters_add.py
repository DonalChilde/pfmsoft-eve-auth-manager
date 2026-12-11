"""Tests for the characters add CLI command."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import pytest
import typer
from typer.testing import CliRunner

import pfmsoft.eve_auth_manager.cli.characters.add as add_module
import pfmsoft.eve_auth_manager.cli.main_typer as main_typer
import pfmsoft.eve_auth_manager.service as service_module
from pfmsoft.eve_auth_manager.auth.oauth_tokens import (
    DecodeTokenError,
    NewTokenRequestError,
)
from pfmsoft.eve_auth_manager.cli.characters.add import add
from pfmsoft.eve_auth_manager.models import AuthorizedCharacter, OauthToken
from pfmsoft.eve_auth_manager.service import AuthorizationCallbackError
from pfmsoft.eve_auth_manager.settings import (
    SETTINGS_KEY,
    EveAuthManagerSettings,
)
from pfmsoft.eve_auth_manager.user_agent import USER_AGENT


def _make_context(tmp_path: Path) -> SimpleNamespace:
    """Build a minimal context object with configured settings."""
    settings = EveAuthManagerSettings(
        application_directory=tmp_path,
        authorization_database_path=tmp_path / "auth.db",
        logging_directory=tmp_path / "logs",
    )
    return SimpleNamespace(obj={SETTINGS_KEY: settings})


def _make_character(*, credential_id: UUID, character_id: int) -> AuthorizedCharacter:
    """Create an authorized character value for mocked token flow results."""
    return AuthorizedCharacter(
        character_id=character_id,
        credential_id=credential_id,
        character_name="Jane Capsuleer",
        expires_at=4_600,
        oauth_token=OauthToken(
            token_data={
                "access_token": "access-token",
                "refresh_token": "refresh-token",
                "expires_in": 3_600,
                "token_type": "Bearer",
            }
        ),
    )


@pytest.mark.parametrize(
    ("failure_stage", "error", "message"),
    [
        (
            "exchange",
            NewTokenRequestError("private-token-marker"),
            "Token request failed.",
        ),
        (
            "validate",
            DecodeTokenError("private-token-marker"),
            "Token validation failed.",
        ),
    ],
)
@pytest.mark.parametrize("quiet", [False, True])
def test_add_reports_token_failures_without_storing_character(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    failure_stage: str,
    error: Exception,
    message: str,
    quiet: bool,
) -> None:
    """Report token errors without exposing details or storing a character."""
    manager = MagicMock()
    manager.__enter__.return_value = manager
    manager.get_credential.return_value = SimpleNamespace(
        credential_id=UUID(int=1),
        clientId="client",
        callbackUrl="http://localhost/callback",
        scopes=[],
    )
    manager.get_all_character_ids.return_value = {}
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    monkeypatch.setattr(add_module.webbrowser, "open", MagicMock(return_value=True))
    monkeypatch.setattr(
        add_module,
        "start_web_server_and_listen_for_code",
        MagicMock(return_value="code"),
    )
    monkeypatch.setattr(
        service_module,
        "generate_request_params",
        MagicMock(
            return_value=SimpleNamespace(
                redirect_url="https://example.test/authorize",
                state="state",
                code_verifier="verifier",
            )
        ),
    )
    exchange = MagicMock(
        return_value=OauthToken(
            token_data={
                "access_token": "access-token",
                "refresh_token": "refresh-token",
                "expires_in": 1200,
                "token_type": "Bearer",
            }
        )
    )
    validate = MagicMock()
    (exchange if failure_stage == "exchange" else validate).side_effect = error
    monkeypatch.setattr(service_module.token_tools, "request_new_token", exchange)
    monkeypatch.setattr(service_module.token_tools, "validate_token", validate)
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        "add",
        "--character-id",
        "42",
        "--credential-name",
        "main",
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert result.stdout == ""
    assert message in result.stderr
    assert "private-token-marker" not in result.stderr
    assert "Successfully added" not in result.stderr
    manager.add_character.assert_not_called()
    manager.__exit__.assert_called_once()
    assert manager.__exit__.call_args.args[1] is error
    if failure_stage == "exchange":
        validate.assert_not_called()


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (ValueError("private-oauth-marker"), "OAuth callback failed."),
        (RuntimeError("private-oauth-marker"), "OAuth callback failed."),
    ],
)
@pytest.mark.parametrize("quiet", [False, True])
def test_add_reports_callback_failures_without_exposing_details(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    error: Exception,
    message: str,
    quiet: bool,
) -> None:
    """Malformed or incomplete callback failures are sanitized."""
    manager = MagicMock()
    manager.__enter__.return_value = manager
    manager.get_credential.return_value = SimpleNamespace(
        credential_id=UUID(int=1),
        clientId="client",
        callbackUrl="http://localhost/callback",
        scopes=[],
    )
    manager.get_all_character_ids.return_value = {}
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    monkeypatch.setattr(add_module.webbrowser, "open", MagicMock(return_value=True))
    monkeypatch.setattr(
        add_module,
        "start_web_server_and_listen_for_code",
        MagicMock(side_effect=error),
    )
    monkeypatch.setattr(
        service_module,
        "generate_request_params",
        MagicMock(
            return_value=SimpleNamespace(
                redirect_url="https://example.test/authorize",
                state="state",
                code_verifier="verifier",
            )
        ),
    )
    args = [
        "--application-directory",
        str(tmp_path),
        "characters",
        "add",
        "--character-id",
        "42",
        "--credential-name",
        "main",
    ]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(main_typer.app, args)

    assert result.exit_code == 1
    assert result.stdout == ""
    assert message in result.stderr
    assert "private-oauth-marker" not in result.stderr
    manager.add_character.assert_not_called()
    manager.__exit__.assert_called_once()
    closed_error = manager.__exit__.call_args.args[1]
    assert isinstance(closed_error, AuthorizationCallbackError)
    assert closed_error.__cause__ is error


def test_add_preserves_unexpected_failures(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Unexpected failures are not translated into token errors."""
    manager = MagicMock()
    manager.__enter__.return_value = manager
    error = RuntimeError("unexpected failure")
    manager.get_credential.side_effect = error
    monkeypatch.setattr(
        service_module, "SqliteAuthManager", MagicMock(return_value=manager)
    )
    monkeypatch.setattr(main_typer, "setup_logging", MagicMock())
    result = CliRunner().invoke(
        main_typer.app,
        [
            "--application-directory",
            str(tmp_path),
            "characters",
            "add",
            "--character-id",
            "42",
            "--credential-name",
            "main",
            "--quiet",
        ],
    )

    assert result.exception is error
    assert result.stdout == ""
    manager.add_character.assert_not_called()
    manager.__exit__.assert_called_once()


def test_add_requires_credential_selector(tmp_path: Path) -> None:
    """Add should require either a credential ID or credential name."""
    ctx = _make_context(tmp_path)

    with pytest.raises(typer.BadParameter, match="Either --credential-id"):
        add(ctx, 77, quiet=True)  # type: ignore[arg-type]


def test_add_exits_cleanly_when_character_is_already_authorized(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Add should stop before OAuth work when the character already exists."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("88888888-8888-8888-8888-888888888888")

    class FakeManager:
        oauth_metadata = SimpleNamespace(
            authorization_endpoint="https://login.eveonline.com/authorize"
        )

        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self,
            *,
            credential_id: UUID | None = None,
            credential_name: str | None = None,
        ) -> object:
            return SimpleNamespace(
                credential_id=credential_id,
                clientId="client-id",
                callbackUrl="http://localhost/callback",
                scopes=["scope.one"],
            )

        def get_all_character_ids(self, requested_id: UUID) -> dict[int, str]:
            assert requested_id == credential_id
            return {77: "Jane Capsuleer"}

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(
        service_module,
        "generate_request_params",
        lambda **kwargs: pytest.fail("generate_request_params should not be called"),
    )

    add(ctx, 77, credential_id=credential_id, quiet=True)  # type: ignore[arg-type]


def test_add_completes_successful_authorization_flow(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Add should request, validate, and store a new authorized character."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("99999999-9999-9999-9999-999999999999")
    calls: dict[str, object] = {}
    session = object()
    jwks_client = object()
    oauth_metadata = SimpleNamespace(
        authorization_endpoint="https://login.eveonline.com/authorize"
    )
    validated_token = SimpleNamespace(character_id=42, character_name="Jane Capsuleer")

    class FakeManager:
        def __init__(self) -> None:
            self.oauth_metadata = oauth_metadata
            self.session = session
            self.jwks_client = jwks_client

        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self,
            *,
            credential_id: UUID | None = None,
            credential_name: str | None = None,
        ) -> object:
            calls["get_credential"] = {
                "credential_id": credential_id,
                "credential_name": credential_name,
            }
            return SimpleNamespace(
                credential_id=credential_id,
                clientId="client-id",
                callbackUrl="http://localhost/callback",
                scopes=["scope.one", "scope.two"],
            )

        def get_all_character_ids(self, credential_id: UUID) -> dict[int, str]:
            calls["get_all_character_ids"] = credential_id
            return {}

        def add_character(
            self, *, credential_id: UUID, character: AuthorizedCharacter
        ) -> None:
            calls["add_character"] = {
                "credential_id": credential_id,
                "character": character,
            }

    request_params = SimpleNamespace(
        redirect_url="https://login.eveonline.com/authorize?foo=bar",
        state="expected-state",
        code_verifier="verifier-value",
    )
    oauth_token = OauthToken(
        token_data={
            "access_token": "access-token",
            "refresh_token": "refresh-token",
            "expires_in": 3_600,
            "token_type": "Bearer",
        }
    )
    character_token = _make_character(credential_id=credential_id, character_id=42)

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(
        service_module,
        "generate_request_params",
        lambda **kwargs: (
            calls.__setitem__("request_params_kwargs", kwargs) or request_params
        ),
    )
    monkeypatch.setattr(
        add_module,
        "start_web_server_and_listen_for_code",
        lambda **kwargs: calls.__setitem__("listen_kwargs", kwargs) or "auth-code",
    )
    monkeypatch.setattr(
        service_module.token_tools,
        "request_new_token",
        lambda **kwargs: (
            calls.__setitem__("request_new_token_kwargs", kwargs) or oauth_token
        ),
    )
    monkeypatch.setattr(
        service_module.token_tools,
        "validate_token",
        lambda **kwargs: (
            calls.__setitem__("validate_token_kwargs", kwargs) or validated_token
        ),
    )
    monkeypatch.setattr(
        service_module.token_tools,
        "create_character_token",
        lambda **kwargs: (
            calls.__setitem__("create_character_token_kwargs", kwargs)
            or character_token
        ),
    )

    add(
        ctx,
        42,
        credential_id=credential_id,
        browser_auto_open=False,
        server_timeout=45,
        quiet=True,
    )  # type: ignore[arg-type]

    assert calls["get_credential"] == {
        "credential_id": credential_id,
        "credential_name": None,
    }
    assert calls["get_all_character_ids"] == credential_id
    assert calls["request_params_kwargs"] == {
        "client_id": "client-id",
        "callback_url": "http://localhost/callback",
        "authorization_endpoint": "https://login.eveonline.com/authorize",
        "scopes": ["scope.one", "scope.two"],
    }
    assert calls["listen_kwargs"] == {
        "redirect_url": "http://localhost/callback",
        "expected_state": "expected-state",
        "timeout_seconds": 45,
    }
    assert calls["request_new_token_kwargs"] == {
        "session": session,
        "client_id": "client-id",
        "authorization_code": "auth-code",
        "code_verifier": "verifier-value",
        "oauth_metadata": oauth_metadata,
        "user_agent": USER_AGENT,
    }
    assert calls["validate_token_kwargs"] == {
        "access_token": "access-token",
        "jwks_client": jwks_client,
        "oauth_metadata": oauth_metadata,
    }
    assert calls["create_character_token_kwargs"] == {
        "credential_id": credential_id,
        "oauth_token": oauth_token,
        "validated_token": validated_token,
    }
    assert calls["add_character"] == {
        "credential_id": credential_id,
        "character": character_token,
    }


def test_add_exits_when_authorization_code_is_not_received(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Add should fail when the local callback server does not receive a code."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("15151515-1515-1515-1515-151515151515")

    class FakeManager:
        oauth_metadata = SimpleNamespace(
            authorization_endpoint="https://login.eveonline.com/authorize"
        )

        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self,
            *,
            credential_id: UUID | None = None,
            credential_name: str | None = None,
        ) -> object:
            return SimpleNamespace(
                credential_id=credential_id,
                clientId="client-id",
                callbackUrl="http://localhost/callback",
                scopes=["scope.one"],
            )

        def get_all_character_ids(self, requested_id: UUID) -> dict[int, str]:
            assert requested_id == credential_id
            return {}

    request_params = SimpleNamespace(
        redirect_url="https://login.eveonline.com/authorize?foo=bar",
        state="expected-state",
        code_verifier="verifier-value",
    )

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(
        service_module, "generate_request_params", lambda **kwargs: request_params
    )
    monkeypatch.setattr(
        add_module,
        "start_web_server_and_listen_for_code",
        lambda **kwargs: None,
    )
    monkeypatch.setattr(
        service_module.token_tools,
        "request_new_token",
        lambda **kwargs: pytest.fail("request_new_token should not be called"),
    )

    with pytest.raises(typer.Exit) as exc_info:
        add(ctx, 42, credential_id=credential_id, browser_auto_open=False, quiet=True)  # type: ignore[arg-type]

    assert exc_info.value.exit_code == 1


def test_add_exits_when_validated_character_does_not_match_request(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Add should fail when the returned token belongs to a different character."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("16161616-1616-1616-1616-161616161616")

    class FakeManager:
        oauth_metadata = SimpleNamespace(
            authorization_endpoint="https://login.eveonline.com/authorize"
        )
        session = object()
        jwks_client = object()

        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self,
            *,
            credential_id: UUID | None = None,
            credential_name: str | None = None,
        ) -> object:
            return SimpleNamespace(
                credential_id=credential_id,
                clientId="client-id",
                callbackUrl="http://localhost/callback",
                scopes=["scope.one"],
            )

        def get_all_character_ids(self, requested_id: UUID) -> dict[int, str]:
            assert requested_id == credential_id
            return {}

        def add_character(
            self, *, credential_id: UUID, character: AuthorizedCharacter
        ) -> None:
            pytest.fail("add_character should not be called")

    request_params = SimpleNamespace(
        redirect_url="https://login.eveonline.com/authorize?foo=bar",
        state="expected-state",
        code_verifier="verifier-value",
    )
    oauth_token = OauthToken(
        token_data={
            "access_token": "access-token",
            "refresh_token": "refresh-token",
            "expires_in": 3_600,
            "token_type": "Bearer",
        }
    )
    mismatched_character = _make_character(
        credential_id=credential_id, character_id=999
    )

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(
        service_module, "generate_request_params", lambda **kwargs: request_params
    )
    monkeypatch.setattr(
        add_module,
        "start_web_server_and_listen_for_code",
        lambda **kwargs: "auth-code",
    )
    monkeypatch.setattr(
        service_module.token_tools,
        "request_new_token",
        lambda **kwargs: oauth_token,
    )
    monkeypatch.setattr(
        service_module.token_tools,
        "validate_token",
        lambda **kwargs: SimpleNamespace(
            character_id=999, character_name="Other Character"
        ),
    )
    monkeypatch.setattr(
        service_module.token_tools,
        "create_character_token",
        lambda **kwargs: mismatched_character,
    )

    with pytest.raises(typer.Exit) as exc_info:
        add(ctx, 42, credential_id=credential_id, browser_auto_open=False, quiet=True)  # type: ignore[arg-type]

    assert exc_info.value.exit_code == 1


@pytest.mark.parametrize(
    ("opened", "expected_messages"),
    [
        (True, ["Opened browser for authorization."]),
        (
            False,
            [
                "Could not automatically open browser. Visit this URL to continue:",
                "https://login.eveonline.com/authorize?foo=bar",
            ],
        ),
    ],
)
def test_add_browser_auto_open_reports_result(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    opened: bool,
    expected_messages: list[str],
) -> None:
    """Add should report whether automatic browser launch succeeded."""
    ctx = _make_context(tmp_path)
    credential_id = UUID("20202020-2020-2020-2020-202020202020")
    oauth_metadata = SimpleNamespace(
        authorization_endpoint="https://login.eveonline.com/authorize"
    )
    oauth_token = OauthToken(
        token_data={
            "access_token": "access-token",
            "refresh_token": "refresh-token",
            "expires_in": 3_600,
            "token_type": "Bearer",
        }
    )
    validated_token = SimpleNamespace(character_id=42, character_name="Jane Capsuleer")
    character_token = _make_character(credential_id=credential_id, character_id=42)
    request_params = SimpleNamespace(
        redirect_url="https://login.eveonline.com/authorize?foo=bar",
        state="expected-state",
        code_verifier="verifier-value",
    )
    printed: list[str] = []

    class FakeConsole:
        def __init__(self, **kwargs: object) -> None:
            return None

        def print(self, message: str) -> None:
            printed.append(message)

    class FakeManager:
        def __init__(self) -> None:
            self.session = object()
            self.jwks_client = object()
            self.oauth_metadata = oauth_metadata

        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self,
            *,
            credential_id: UUID | None = None,
            credential_name: str | None = None,
        ) -> object:
            return SimpleNamespace(
                credential_id=credential_id,
                clientId="client-id",
                callbackUrl="http://localhost/callback",
                scopes=["scope.one"],
            )

        def get_all_character_ids(self, requested_id: UUID) -> dict[int, str]:
            assert requested_id == credential_id
            return {}

        def add_character(
            self, *, credential_id: UUID, character: AuthorizedCharacter
        ) -> None:
            assert (
                credential_id
                == character.credential_id
                == UUID("20202020-2020-2020-2020-202020202020")
            )

    monkeypatch.setattr(add_module, "Console", FakeConsole)
    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(
        add_module, "webbrowser", SimpleNamespace(open=lambda url: opened)
    )
    monkeypatch.setattr(
        service_module, "generate_request_params", lambda **kwargs: request_params
    )
    monkeypatch.setattr(
        add_module,
        "start_web_server_and_listen_for_code",
        lambda **kwargs: "auth-code",
    )
    monkeypatch.setattr(
        service_module.token_tools, "request_new_token", lambda **kwargs: oauth_token
    )
    monkeypatch.setattr(
        service_module.token_tools, "validate_token", lambda **kwargs: validated_token
    )
    monkeypatch.setattr(
        service_module.token_tools,
        "create_character_token",
        lambda **kwargs: character_token,
    )

    add(ctx, 42, credential_id=credential_id, browser_auto_open=True, quiet=False)  # type: ignore[arg-type]

    assert printed[: len(expected_messages)] == expected_messages


def test_add_resolves_credentials_by_name(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Add should use `credential_name` when no credential ID is provided."""
    ctx = _make_context(tmp_path)
    resolved_cred_id = UUID("23232323-2323-2323-2323-232323232323")
    calls: dict[str, object] = {}
    oauth_metadata = SimpleNamespace(
        authorization_endpoint="https://login.eveonline.com/authorize"
    )
    request_params = SimpleNamespace(
        redirect_url="https://login.eveonline.com/authorize?foo=bar",
        state="expected-state",
        code_verifier="verifier-value",
    )
    oauth_token = OauthToken(
        token_data={
            "access_token": "access-token",
            "refresh_token": "refresh-token",
            "expires_in": 3_600,
            "token_type": "Bearer",
        }
    )
    validated_token = SimpleNamespace(character_id=42, character_name="Jane Capsuleer")
    character_token = _make_character(credential_id=resolved_cred_id, character_id=42)

    class FakeManager:
        def __init__(self) -> None:
            self.oauth_metadata = oauth_metadata
            self.session = object()
            self.jwks_client = object()

        def __enter__(self) -> "FakeManager":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

        def get_credential(
            self,
            *,
            credential_id: UUID | None = None,
            credential_name: str | None = None,
        ) -> object:
            calls["get_credential"] = {
                "credential_id": credential_id,
                "credential_name": credential_name,
            }
            return SimpleNamespace(
                credential_id=resolved_cred_id,
                clientId="client-id",
                callbackUrl="http://localhost/callback",
                scopes=["scope.one"],
            )

        def get_all_character_ids(self, credential_id: UUID) -> dict[int, str]:
            calls["get_all_character_ids"] = credential_id
            return {}

        def add_character(
            self, *, credential_id: UUID, character: AuthorizedCharacter
        ) -> None:
            calls["add_character"] = {
                "credential_id": credential_id,
                "character": character,
            }

    monkeypatch.setattr(service_module, "SqliteAuthManager", lambda path: FakeManager())
    monkeypatch.setattr(
        service_module, "generate_request_params", lambda **kwargs: request_params
    )
    monkeypatch.setattr(
        add_module,
        "start_web_server_and_listen_for_code",
        lambda **kwargs: "auth-code",
    )
    monkeypatch.setattr(
        service_module.token_tools, "request_new_token", lambda **kwargs: oauth_token
    )
    monkeypatch.setattr(
        service_module.token_tools, "validate_token", lambda **kwargs: validated_token
    )
    monkeypatch.setattr(
        service_module.token_tools,
        "create_character_token",
        lambda **kwargs: character_token,
    )

    add(ctx, 42, credential_name="main", browser_auto_open=False, quiet=True)  # type: ignore[arg-type]

    assert calls["get_credential"] == {"credential_id": None, "credential_name": "main"}
    assert calls["get_all_character_ids"] == resolved_cred_id
    assert calls["add_character"] == {
        "credential_id": resolved_cred_id,
        "character": character_token,
    }


def test_add_quiet_still_shows_manual_url_and_timeout_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Quiet mode must not hide information needed to complete authorization."""

    class FakeService:
        def __enter__(self) -> "FakeService":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
            pass

        def authorize_character(self, **kwargs: object) -> object:
            callback = kwargs["get_authorization_code"]
            assert callable(callback)
            return callback("https://sso.example/auth", "http://localhost", "state")

    def wait_for_code(**kwargs: object) -> str:
        raise TimeoutError("callback timed out")

    monkeypatch.setattr(add_module, "EveAuthManager", lambda path: FakeService())
    monkeypatch.setattr(
        add_module, "start_web_server_and_listen_for_code", wait_for_code
    )

    with pytest.raises(typer.Exit) as exc_info:
        add(
            _make_context(tmp_path),
            42,
            credential_name="main",
            browser_auto_open=False,
            quiet=True,
        )  # type: ignore[arg-type]

    assert exc_info.value.exit_code == 1
    captured = capsys.readouterr()
    assert "https://sso.example/auth" in captured.err
    assert "OAuth callback timed out." in captured.err
