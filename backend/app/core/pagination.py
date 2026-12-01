"""Shared pagination helpers for consistent limit/offset bounds and response headers."""
from fastapi import Response

DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200


def set_pagination_headers(response: Response, *, total: int, limit: int, offset: int) -> None:
    """Attach standard pagination metadata headers while preserving list JSON responses."""
    response.headers["X-Total-Count"] = str(total)
    response.headers["X-Limit"] = str(limit)
    response.headers["X-Offset"] = str(offset)
    response.headers["X-Has-More"] = "true" if (offset + limit) < total else "false"
