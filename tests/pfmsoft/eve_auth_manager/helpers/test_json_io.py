"""Tests for msgspec-backed JSON snippets."""

from pfmsoft.eve_auth_manager.helpers.json_io import json_dumps, json_loads


def test_json_helpers_round_trip_supported_values() -> None:
    """JSON helpers should preserve supported application values."""
    value = {
        "name": "Caf\u00e9",
        "scopes": ["one", "two"],
        "expires_in": 1_200,
    }

    encoded = json_dumps(value)

    assert isinstance(encoded, str)
    assert json_loads(encoded) == value


def test_json_loads_accepts_bytes() -> None:
    """JSON decoding should accept text and byte inputs."""
    assert json_loads(b'{"enabled": true}') == {"enabled": True}
