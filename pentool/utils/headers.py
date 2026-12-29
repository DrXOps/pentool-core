"""Case-insensitive response-header lookup shared by auth, CSRF and checks."""

from __future__ import annotations

from pentool.utils.logging import get_logger

logger = get_logger(__name__)


def response_header(response: object, name: str) -> str:
    """Return the first value of header *name* from ``response.headers``, or ``""``.

    *response* may be any object exposing a ``headers`` mapping/sequence (an
    ``items()`` method).  Matching is case-insensitive; a list/tuple header
    value returns its first element and a missing header or response yields an
    empty string.
    """
    headers = getattr(response, "headers", None)
    if not headers:
        return ""
    try:
        items = headers.items() if hasattr(headers, "items") else []
    except Exception:
        logger.debug("header lookup: headers.items() failed", exc_info=True)
        items = []
    for key, value in items:
        if str(key).lower() == name.lower():
            if isinstance(value, (list, tuple)):
                return str(value[0]) if value else ""
            return str(value)
    return ""
