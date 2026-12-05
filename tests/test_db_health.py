"""Integration tests for SQLAlchemy schema creation and FastAPI health endpoint."""

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import inspect

from app.db.session import create_db_engine, init_db
from app.main import create_app


def test_database_tables_created(tmp_path: Path) -> None:
    db_file = tmp_path / "test_nettrace.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)

    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    expected = {
        "scan_jobs",
        "assets",
        "host_snapshots",
        "service_observations",
        "vulnerabilities",
        "findings",
        "scan_deltas",
        "feed_sync_logs",
    }
    assert expected.issubset(tables)
    engine.dispose()


def test_health_and_root_endpoints(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "api_test.db"
    monkeypatch.setenv("NETTRACE_DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NETTRACE_DATA_DIR", str(tmp_path))

    # Clear cached settings & reset singleton engine/session for isolated test DB
    from app.config import get_settings
    from app.db import session as db_session

    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None

    app = create_app()
    with TestClient(app) as client:
        root_resp = client.get("/")
        assert root_resp.status_code == 200
        assert root_resp.json()["application"] == "NetTrace"

        health_resp = client.get("/api/v1/health")
        assert health_resp.status_code == 200
        payload = health_resp.json()
        assert payload["status"] == "ok"
        assert payload["database"] == "connected"
        assert "192.168.56.0/24" in payload["allowed_cidrs"]

    if db_session._engine is not None:
        db_session._engine.dispose()
    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None
