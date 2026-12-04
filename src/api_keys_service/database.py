"""Database connections owned by one API Keys runtime process."""

import os

from controlplane_db.session import normalize_database_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine


def runtime_engine(database_url: str) -> AsyncEngine:
    """Bound all startup and request connections to this runtime's allocation."""
    try:
        size = int(os.getenv("API_KEYS_DB_POOL_SIZE", "2"))
        overflow = int(os.getenv("API_KEYS_DB_MAX_OVERFLOW", "0"))
    except ValueError:
        raise ValueError("API Keys database pool settings must be integers") from None
    if not 1 <= size <= 2 or not 0 <= overflow <= 2 - size:
        raise ValueError("API Keys database pool size and overflow must allow one or two clients")

    # The driver reads its passfile when opening each new physical connection.
    # A checkout also replaces connections closed by the database or proxy.
    return create_async_engine(
        normalize_database_url(database_url),
        pool_size=size,
        max_overflow=overflow,
        pool_pre_ping=True,
    )
