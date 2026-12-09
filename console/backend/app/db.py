from functools import lru_cache

from sqlalchemy import create_engine

from .config import get_settings


@lru_cache
def engine():
    return create_engine(get_settings().database_url, pool_pre_ping=True, pool_size=5)


def get_conn():
    """One transaction per request; rolls back on any exception."""
    with engine().begin() as conn:
        yield conn
