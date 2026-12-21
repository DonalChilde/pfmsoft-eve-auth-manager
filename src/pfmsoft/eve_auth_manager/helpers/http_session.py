"""Create configured synchronous HTTP clients."""

from collections.abc import Generator
from contextlib import contextmanager

from httpx2 import Client


def config_http_client(*, user_agent: str) -> Client:
    """Return an HTTP client configured with the supplied User-Agent."""
    return Client(headers={"User-Agent": user_agent})


@contextmanager
def client_manager(*, user_agent: str) -> Generator[Client]:
    """Yield a configured HTTP client and close it on exit."""
    with config_http_client(user_agent=user_agent) as client:
        yield client
