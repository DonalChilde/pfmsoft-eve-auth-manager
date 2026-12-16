"""Tests for the public ESI name lookup API."""

from typing import Self
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError

import pfmsoft.eve_auth_manager.name_lookup as name_lookup
from pfmsoft.eve_auth_manager.settings import EVE_AUTH_IDENTITY
from pfmsoft.eve_auth_manager.snippets.user_agent import (
    HostIdentity,
    build_user_agent,
)


def test_lookup_names_returns_grouped_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Character and non-character ESI results are returned without filtering."""
    expected = {
        "characters": [{"id": 123, "name": "Jane Capsuleer"}],
        "inventory_types": [{"id": 34, "name": "Tritanium"}],
        "stations": [{"id": 60000001, "name": "Station"}],
    }
    calls: list[object] = []

    class Response:
        def raise_for_status(self) -> None:
            calls.append("status checked")

        def json(self) -> object:
            return expected

    class Client:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            calls.append("closed")

        def post(self, *, url: str, json: list[str]) -> Response:
            calls.append((url, json))
            return Response()

    monkeypatch.setattr(name_lookup, "client_manager", lambda **kwargs: Client())

    result = name_lookup.lookup_names(["Jane Capsuleer", "Tritanium", "Station"])

    assert result == expected
    assert calls == [
        (name_lookup.SEARCH_ENDPOINT, ["Jane Capsuleer", "Tritanium", "Station"]),
        "status checked",
        "closed",
    ]


@pytest.mark.parametrize("payload", [{}, {"inventory_types": [{"id": "bad"}]}])
def test_lookup_names_validates_esi_responses(
    monkeypatch: pytest.MonkeyPatch, payload: object
) -> None:
    """Empty results are returned, but malformed responses raise validation errors."""

    class Response:
        def raise_for_status(self) -> None:
            pass

        def json(self) -> object:
            return payload

    class Client:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def post(self, *, url: str, json: list[str]) -> Response:
            return Response()

    monkeypatch.setattr(name_lookup, "client_manager", lambda **kwargs: Client())

    if payload:
        with pytest.raises(ValidationError):
            name_lookup.lookup_names(["Tritanium"])
    else:
        assert name_lookup.lookup_names(["Missing"]) == {}


def test_lookup_names_rejects_empty_input() -> None:
    """An empty name list fails before any network request."""
    with pytest.raises(ValueError, match="at least one"):
        name_lookup.lookup_names([])


def test_lookup_names_rejects_an_explicit_empty_identity_chain() -> None:
    """An explicit host chain must contain a primary application."""
    with pytest.raises(ValueError, match="primary application"):
        name_lookup.lookup_names(["Tritanium"], host_identity=[])


def test_lookup_names_rejects_unsafe_identity_before_opening_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unsafe identity fields cannot reach an HTTP client."""
    client = MagicMock()
    monkeypatch.setattr(name_lookup, "client_manager", client)
    identities: list[HostIdentity] = [
        {"product_name": "app", "version": "v1", "contact": "bad\r\nheader"}
    ]

    with pytest.raises(ValueError):
        name_lookup.lookup_names(["Tritanium"], host_identity=identities)

    client.assert_not_called()


def test_lookup_names_passes_host_identity_to_http_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Programmatic lookup attributes the embedding host in its request."""
    host_identity: list[HostIdentity] = [
        {"product_name": "MyGameBot", "version": "1.2", "contact": "ops@example.com"},
        {"product_name": "Plugin"},
    ]
    client_options: dict[str, object] = {}

    class Response:
        def raise_for_status(self) -> None:
            pass

        def json(self) -> object:
            return {}

    class Client:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def post(self, *, url: str, json: list[str]) -> Response:
            return Response()

    def create_client(**kwargs: object) -> Client:
        client_options.update(kwargs)
        return Client()

    monkeypatch.setattr(name_lookup, "client_manager", create_client)

    assert name_lookup.lookup_names(["Tritanium"], host_identity=host_identity) == {}
    assert client_options["user_agent"] == build_user_agent(
        [*host_identity, EVE_AUTH_IDENTITY]
    )


def test_lookup_names_propagates_http_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Lookup failures must not be presented as an empty result."""

    class Response:
        def raise_for_status(self) -> None:
            raise RuntimeError("HTTP failure")

    class Client:
        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def post(self, *, url: str, json: list[str]) -> Response:
            return Response()

    monkeypatch.setattr(name_lookup, "client_manager", lambda **kwargs: Client())
    with pytest.raises(RuntimeError, match="HTTP failure"):
        name_lookup.lookup_names(["Tritanium"])
