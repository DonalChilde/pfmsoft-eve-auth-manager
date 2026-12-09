"""Look up EVE Online universe entity IDs by exact name."""

from typing import TypedDict

from pfmsoft.eve_snippets.httpx2.http_session_factory import client_manager
from pydantic import TypeAdapter

from pfmsoft.eve_auth_manager.settings import USER_AGENT

SEARCH_ENDPOINT = "https://esi.evetech.net/universe/ids"
"""ESI universe IDs lookup endpoint."""


class NameLookupEntity(TypedDict):
    """An entity returned by ESI."""

    id: int
    name: str


NameLookupResult = dict[str, list[NameLookupEntity]]
"""Entity records grouped by the category names returned by ESI."""

_result_adapter = TypeAdapter(NameLookupResult)


def lookup_names(names: list[str]) -> NameLookupResult:
    """Return ESI universe entities matching the supplied exact names.

    Matching is case-insensitive. Results are grouped by ESI entity category;
    unmatched names do not appear in the result.

    Args:
        names: One or more EVE entity names to look up.

    Returns:
        Matching entities grouped by ESI category, or an empty mapping.

    Raises:
        ValueError: If no names are supplied.
        httpx2.HTTPError: If the request fails.
        pydantic.ValidationError: If the response has an invalid shape.
    """
    if not names:
        raise ValueError("Provide at least one name to look up.")
    with client_manager(user_agent=USER_AGENT) as session:
        response = session.post(url=SEARCH_ENDPOINT, json=names)
        response.raise_for_status()
        return _result_adapter.validate_python(response.json())
