"""Look up EVE Online universe entity IDs by exact name."""

from collections.abc import Sequence
from typing import TypedDict

import msgspec

from pfmsoft.eve_auth_manager.helpers.http_session import client_manager
from pfmsoft.eve_auth_manager.settings import EVE_AUTH_IDENTITY
from pfmsoft.eve_auth_manager.snippets.user_agent import (
    HostIdentity,
    build_user_agent,
)

SEARCH_ENDPOINT = "https://esi.evetech.net/universe/ids"
"""ESI universe IDs lookup endpoint."""


class NameLookupEntity(TypedDict):
    """An entity returned by ESI."""

    id: int
    name: str


NameLookupResult = dict[str, list[NameLookupEntity]]
"""Entity records grouped by the category names returned by ESI."""


def lookup_names(
    names: list[str],
    *,
    host_identity: Sequence[HostIdentity] | None = None,
) -> NameLookupResult:
    """Return ESI universe entities matching the supplied exact names.

    Matching is case-insensitive. Results are grouped by ESI entity category;
    unmatched names do not appear in the result.

    Args:
        names: One or more EVE entity names to look up.
        host_identity: Optional narrow-to-broad host identity chain.

    Returns:
        Matching entities grouped by ESI category, or an empty mapping.

    Raises:
        ValueError: If no names are supplied.
        httpx2.HTTPError: If the request fails.
        json.JSONDecodeError: If the response is not valid JSON.
        msgspec.ValidationError: If the response has an invalid shape.
    """
    if not names:
        raise ValueError("Provide at least one name to look up.")
    if host_identity is not None and not host_identity:
        raise ValueError("The host identity chain must include a primary application.")
    user_agent = build_user_agent([*(host_identity or ()), EVE_AUTH_IDENTITY])
    with client_manager(user_agent=user_agent) as session:
        response = session.post(url=SEARCH_ENDPOINT, json=names)
        response.raise_for_status()
        return msgspec.convert(response.json(), type=NameLookupResult, strict=True)
