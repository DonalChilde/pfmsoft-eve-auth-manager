"""Project test suite."""

import typer
from typer.core import TyperCommand


def make_context(
    obj: object = None, *, invoked_subcommand: str | None = None
) -> typer.Context:
    """Create a real Typer context for direct callback tests."""
    context = typer.Context(TyperCommand(name="test"), obj=obj)
    context.invoked_subcommand = invoked_subcommand
    return context


class OAuthResponseStub:
    """Response double for token wrapper tests that replace HTTP operations."""

    status_code = 200

    def raise_for_status(self) -> None:
        """Satisfy the response interface without performing network work."""
        raise AssertionError("Unexpected HTTP response use")

    def json(self) -> object:
        """Satisfy the response interface without returning unrequested data."""
        raise AssertionError("Unexpected HTTP response use")


class OAuthSessionStub:
    """Synchronous client double for wrapper tests."""

    def post(
        self, url: str, *, headers: dict[str, str], data: dict[str, str]
    ) -> OAuthResponseStub:
        """Reject unexpected HTTP requests."""
        raise AssertionError("Unexpected HTTP request")


class AsyncOAuthSessionStub:
    """Asynchronous client double for wrapper tests."""

    async def post(
        self, url: str, *, headers: dict[str, str], data: dict[str, str]
    ) -> OAuthResponseStub:
        """Reject unexpected HTTP requests."""
        raise AssertionError("Unexpected HTTP request")


class SigningKeyStub:
    """Signing-key double for token wrapper tests."""

    key = "test-signing-key"


class JwksClientStub:
    """JWKS client double for token wrapper tests."""

    def get_signing_key(self, kid: str) -> SigningKeyStub:
        """Reject unexpected signing-key lookups."""
        raise AssertionError(f"Unexpected signing-key lookup: {kid}")
