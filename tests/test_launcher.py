"""Unit tests for the cross-platform run.py launcher."""

from pathlib import Path

from app.config import get_settings
from app.db import session as db_session
from app.db.models import Vulnerability
from run import build_parser, seed_demo_if_requested


def test_launcher_cli_parser_defaults_and_flags() -> None:
    parser = build_parser()
    defaults = parser.parse_args([])
    assert defaults.host == "127.0.0.1"
    assert defaults.port == 8000
    assert defaults.no_browser is False
    assert defaults.seed_demo is False

    custom = parser.parse_args(
        ["--host", "0.0.0.0", "--port", "9000", "--no-browser", "--seed-demo"]
    )
    assert custom.host == "0.0.0.0"
    assert custom.port == 9000
    assert custom.no_browser is True
    assert custom.seed_demo is True


def test_launcher_seed_demo_populates_sqlite(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "launcher_test.db"
    monkeypatch.setenv("NETTRACE_DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NETTRACE_DATA_DIR", str(tmp_path))

    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None

    try:
        count = seed_demo_if_requested(seed_demo=True)
        assert count >= 5

        with db_session.get_session_factory()() as db:
            assert db.query(Vulnerability).count() >= 5
    finally:
        if db_session._engine is not None:
            db_session._engine.dispose()
        get_settings.cache_clear()
        db_session._engine = None
        db_session._session_factory = None
