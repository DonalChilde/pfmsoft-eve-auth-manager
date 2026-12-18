"""Shared validation for token refresh lifetime thresholds."""

from typing import Annotated

import msgspec

type MinSeconds = Annotated[int, msgspec.Meta(ge=-1, le=1200)]


def validate_min_seconds(value: object) -> None:
    """Validate a refresh threshold, including the force-refresh sentinel.

    Args:
        value: Requested minimum lifetime in seconds.

    Raises:
        ValueError: If value is not -1 or an integer from 0 through 1200.
    """
    if type(value) is not int or value < -1 or value > 1200:
        raise ValueError("min_seconds must be -1 or an integer between 0 and 1200.")
