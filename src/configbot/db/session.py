"""Async SQLAlchemy engine/session management.

Everything downstream of here is async because the applier talks to hosts with
asyncssh; a sync session would block the event loop while a run is streaming logs.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from configbot.config import Settings, get_settings
from configbot.db.models import Base


def _apply_sqlite_pragmas(engine: AsyncEngine) -> None:
    """WAL + foreign keys.

    WAL matters here specifically: the reconcile loop writes plans while the UI
    reads them, and the default rollback journal would serialise those.
    """

    @event.listens_for(engine.sync_engine, "connect")
    def _on_connect(dbapi_conn: Any, _record: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()


class Database:
    def __init__(self, url: str, *, echo: bool = False) -> None:
        self.engine = create_async_engine(url, echo=echo, future=True)
        if url.startswith("sqlite"):
            _apply_sqlite_pragmas(self.engine)
        self.sessionmaker = async_sessionmaker(
            self.engine, expire_on_commit=False, class_=AsyncSession
        )

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        async with self.sessionmaker() as session:
            try:
                yield session
                await session.commit()
            except BaseException:
                await session.rollback()
                raise

    async def create_all(self) -> None:
        """Create the schema directly.

        Used by tests and first-run bootstrap. Production upgrades go through
        Alembic (``configbot db upgrade``).
        """
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def dispose(self) -> None:
        await self.engine.dispose()


_database: Database | None = None


def get_database(settings: Settings | None = None) -> Database:
    global _database
    if _database is None:
        settings = settings or get_settings()
        settings.ensure_dirs()
        _database = Database(settings.database_url)
    return _database


def reset_database() -> None:
    """Drop the cached singleton. Tests use this between cases."""
    global _database
    _database = None
