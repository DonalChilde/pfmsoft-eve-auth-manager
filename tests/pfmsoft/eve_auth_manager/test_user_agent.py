"""Tests for outbound User-Agent identity composition."""

from typing import TypedDict

import pytest

import pfmsoft.eve_auth_manager.settings as settings
import pfmsoft.eve_auth_manager.user_agent as user_agent
from pfmsoft.eve_auth_manager import __app_name__, __url__, __version__
from pfmsoft.eve_auth_manager.user_agent import (
    USER_AGENT,
    HostIdentity,
    build_user_agent,
)


class ExternalIdentity(TypedDict):
    """A host's independently declared, structurally compatible identity."""

    product_name: str
    version: str
    contact: str
    extra: str


def test_build_user_agent_preserves_the_standalone_identity() -> None:
    """Without a host identity, the existing User-Agent remains unchanged."""
    assert build_user_agent() == f"{__app_name__}/{__version__} ({__url__})"
    assert build_user_agent() == USER_AGENT


def test_user_agent_is_not_exposed_by_settings() -> None:
    """The default User-Agent belongs to the dedicated User-Agent module."""
    assert not hasattr(settings, "USER_AGENT")


def test_eve_auth_identity_uses_shared_formatting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Eve Auth's identity is formatted like other chain entries."""
    monkeypatch.setattr(
        user_agent,
        "_EVE_AUTH_IDENTITY",
        {"product_name": "EveAuth", "version": "1", "contact": r"ops (night)\team"},
    )
    expected = r"EveAuth/1 (ops \(night\)\\team)"
    identities: list[HostIdentity] = [
        {"product_name": "app", "version": "2", "contact": "contact"}
    ]

    assert build_user_agent() == expected
    assert build_user_agent(identities) == f"app/2 (contact) {expected}"


def test_build_user_agent_orders_the_dependency_chain() -> None:
    """The primary application precedes dependencies and Eve Auth."""
    identities: list[HostIdentity] = [
        {
            "product_name": "MyGameBot",
            "version": "release 1/2",
            "contact": "admin@example.com",
        },
        {"product_name": "Plugin", "version": "v2"},
        {"product_name": "Framework"},
    ]

    assert build_user_agent(identities) == (
        f"MyGameBot/release 1/2 (admin@example.com) Plugin/v2 Framework {USER_AGENT}"
    )


def test_build_user_agent_accepts_external_typed_dict() -> None:
    """A host need not import the library's TypedDict to supply its identity."""
    identity: ExternalIdentity = {
        "product_name": "app",
        "version": "1",
        "contact": "contact",
        "extra": "not included",
    }

    assert build_user_agent([identity]) == f"app/1 (contact) {USER_AGENT}"


@pytest.mark.parametrize(
    "identities",
    [
        [],
        [{"product_name": "app", "version": "1"}],
        [{"product_name": "app", "contact": "contact"}],
        [{"version": "1", "contact": "contact"}],
        [{"product_name": "", "version": "1", "contact": "contact"}],
        [{"product_name": "app", "version": "", "contact": "contact"}],
        [{"product_name": "app", "version": "1", "contact": ""}],
        [{"product_name": "bad\r\nInjected: true", "version": "1", "contact": "c"}],
        [{"product_name": "app", "version": "1.0\nInjected", "contact": "c"}],
        [{"product_name": "app", "version": "1", "contact": "c\r\n"}],
        [{"product_name": "app", "version": "1", "contact": "é"}],
        [{"product_name": "app", "version": 1, "contact": "c"}],
        [
            {"product_name": "app", "version": "1", "contact": "c"},
            {"product_name": "bad\x7f"},
        ],
        [
            {"product_name": "app", "version": "1", "contact": "c"},
            {"product_name": "dep", "version": None},
        ],
    ],
)
def test_build_user_agent_rejects_incomplete_or_unsafe_chains(
    identities: list[HostIdentity],
) -> None:
    """Incomplete primary identities and unsafe fields fail explicitly."""
    with pytest.raises(ValueError):
        build_user_agent(identities)


def test_build_user_agent_escapes_comment_delimiters() -> None:
    """Contact punctuation cannot terminate or alter the host comment."""
    identities: list[HostIdentity] = [
        {
            "product_name": "My Game Bot",
            "version": "release: 1.0",
            "contact": "ops (night)\\shift",
        }
    ]

    assert build_user_agent(identities) == (
        rf"My Game Bot/release: 1.0 (ops \(night\)\\shift) {USER_AGENT}"
    )
