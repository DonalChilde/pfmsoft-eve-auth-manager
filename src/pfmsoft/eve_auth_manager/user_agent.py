"""User-Agent identity composition for outbound HTTP requests."""

from collections.abc import Mapping, Sequence
from typing import NotRequired, ReadOnly, TypedDict, TypeGuard

from pfmsoft.eve_auth_manager import __app_name__, __url__, __version__


class HostIdentity(TypedDict):
    """One application or dependency in a host-provided User-Agent chain."""

    product_name: ReadOnly[str]
    version: NotRequired[ReadOnly[str]]
    contact: NotRequired[ReadOnly[str]]


_EVE_AUTH_IDENTITY: HostIdentity = {
    "product_name": __app_name__,
    "version": __version__,
    "contact": __url__,
}


def _validate_visible_ascii(value: object, *, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} must be a non-empty string.")
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in value):
        raise ValueError(f"{field_name} must contain only printable ASCII characters.")
    return value


def _is_mapping(value: object) -> TypeGuard[Mapping[object, object]]:
    return isinstance(value, Mapping)


def _format_agent(agent: object, *, index: int) -> str:
    if not _is_mapping(agent):
        raise ValueError(f"Host identity at position {index} must be a mapping.")

    host_product = _validate_visible_ascii(
        agent.get("product_name"), field_name=f"host identity {index} product_name"
    )
    for field in ("version", "contact"):
        if index == 0 and field not in agent:
            raise ValueError(f"The primary host identity must include {field}.")
    if "version" in agent:
        version = _validate_visible_ascii(
            agent["version"], field_name=f"host identity {index} version"
        )
        host_product += f"/{version}"
    if "contact" in agent:
        contact = _validate_visible_ascii(
            agent["contact"], field_name=f"host identity {index} contact"
        )
        escaped_contact = (
            contact.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        )
        host_product += f" ({escaped_contact})"
    return host_product


def build_user_agent(
    host_identity: Sequence[HostIdentity] | None = None,
) -> str:
    """Build Eve Auth's User-Agent with an optional narrow-to-broad host chain.

    The first host agent is the primary application and must include a version
    and contact. Remaining dependencies may provide either or both.
    """
    if host_identity is not None and not host_identity:
        raise ValueError("The host identity chain must include a primary application.")

    identities = host_identity if host_identity is not None else ()
    rendered_agents = [
        _format_agent(agent, index=index) for index, agent in enumerate(identities)
    ]
    rendered_agents.append(_format_agent(_EVE_AUTH_IDENTITY, index=len(identities)))
    return " ".join(rendered_agents)


USER_AGENT = build_user_agent()
"""Default User-Agent header value sent to remote OAuth and ESI services."""
