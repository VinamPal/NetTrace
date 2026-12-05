"""SQLAlchemy 2.0 engine, session lifecycle, and SQLite pragma setup."""

from collections.abc import Generator
from typing import Any

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Declarative base for all NetTrace ORM models."""


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a configured SQLAlchemy engine (enabling SQLite foreign keys)."""
    url = database_url or get_settings().database_url
    connect_args: dict[str, Any] = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    engine = create_engine(url, connect_args=connect_args, future=True)

    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.close()

    return engine


_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    """Lazily initialize and return the singleton database engine."""
    global _engine
    if _engine is None:
        settings = get_settings()
        settings.ensure_directories()
        _engine = create_db_engine(settings.database_url)
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Lazily initialize and return the singleton sessionmaker."""
    global _session_factory
    if _session_factory is None:
        _session_factory = sessionmaker(
            bind=get_engine(),
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
    return _session_factory


def init_db(engine: Engine | None = None) -> None:
    """Create all database tables and apply lightweight SQLite column upgrades."""
    import app.db.models  # noqa: F401  # Ensure all ORM models are registered on Base.metadata

    target_engine = engine or get_engine()
    Base.metadata.create_all(bind=target_engine)
    _ensure_sqlite_scan_job_columns(target_engine)


def _ensure_sqlite_scan_job_columns(engine: Engine) -> None:
    """Add new ScanJob progress columns to existing SQLite databases if missing."""
    if engine.dialect.name != "sqlite":
        return
    with engine.begin() as conn:
        cols = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(scan_jobs)")).fetchall()
        }
        if "progress_percent" not in cols:
            conn.execute(
                text(
                    "ALTER TABLE scan_jobs "
                    "ADD COLUMN progress_percent INTEGER NOT NULL DEFAULT 0"
                )
            )
        if "status_message" not in cols:
            conn.execute(
                text("ALTER TABLE scan_jobs ADD COLUMN status_message VARCHAR(255)")
            )


def get_db() -> Generator[Session]:
    """FastAPI dependency that yields a database session and closes it safely."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


def dispose_db() -> None:
    """Dispose the singleton engine and clear cached session state on shutdown."""
    global _engine, _session_factory
    if _engine is not None:
        _engine.dispose()
        _engine = None
    _session_factory = None
