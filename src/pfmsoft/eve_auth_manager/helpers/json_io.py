"""JSON serialization helpers backed by msgspec."""

from typing import Any

import msgspec


def json_dumps(value: object) -> str:
    """Serialize a supported Python value as compact JSON text."""
    return msgspec.json.encode(value).decode("utf-8")


def json_loads(value: str | bytes) -> Any:
    """Deserialize JSON text or bytes into Python values."""
    return msgspec.json.decode(value)
