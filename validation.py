"""Input validation shared by CLI, MCP and service entry points."""

from __future__ import annotations

import re

PACKAGE_NAME_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$"
)
INVALID_PACKAGE_MESSAGE = (
    "invalid package: use the com.example.app format"
)


def validate_package_name(value: object) -> str:
    """Validate an Android package name and return it normalized.

    The regex rejects all shell metacharacters by construction, so the
    package name can never inject commands into device shell strings.

    Raises:
        ValueError: with a clear action message when the format is invalid.
    """
    text = str(value or "").strip()
    if not PACKAGE_NAME_RE.fullmatch(text):
        raise ValueError(f"{INVALID_PACKAGE_MESSAGE} (got {value!r})")
    return text


__all__ = ["INVALID_PACKAGE_MESSAGE", "PACKAGE_NAME_RE", "validate_package_name"]
