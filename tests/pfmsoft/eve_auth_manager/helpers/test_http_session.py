"""Tests for local HTTP client snippets."""

from pfmsoft.eve_auth_manager.helpers.http_session import (
    client_manager,
    config_http_client,
)


def test_config_http_client_sets_user_agent() -> None:
    """Configured clients should send the supplied identity."""
    with config_http_client(user_agent="Host/1") as client:
        assert client.headers["User-Agent"] == "Host/1"


def test_client_manager_closes_client_after_use() -> None:
    """Managed clients should be closed after leaving the context."""
    with client_manager(user_agent="Host/1") as client:
        assert not client.is_closed

    assert client.is_closed
