"""Tests for the public ESI name lookup API."""

from typing import Self

import pytest
from pydantic import ValidationError

import pfmsoft.eve_auth_manager.name_lookup as name_lookup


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
