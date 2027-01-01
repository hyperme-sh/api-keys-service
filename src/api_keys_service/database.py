"""Database connections owned by one API Keys runtime process."""


from controlplane_db.session import normalize_database_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine


def runtime_engine(database_url: str) -> AsyncEngine:

    # The driver reads its passfile when opening each new physical connection.
    # A checkout also replaces connections closed by the database or proxy.
    return create_async_engine(
        normalize_database_url(database_url),
        pool_pre_ping=True,
    )
