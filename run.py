# Copyright (c) 2026 Vinam Pal. All Rights Reserved.
"""Cross-platform launcher for the NetTrace local Web GUI & API service."""

import argparse
import threading
import time
import webbrowser

import uvicorn

from app.config import get_settings
from app.db.session import get_session_factory, init_db
from app.intel.feed_manager import FeedManager
from app.intel.lab_seed import get_offline_lab_seed


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser for starting NetTrace."""
    parser = argparse.ArgumentParser(
        prog="nettrace",
        description="Launch NetTrace local web dashboard and API server.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument("--reload", action="store_true", help="Enable Uvicorn auto-reload")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the Web GUI in a browser",
    )
    parser.add_argument(
        "--seed-demo",
        action="store_true",
        help="Seed curated offline VirtualBox lab CVE records on startup",
    )
    return parser


def seed_demo_if_requested(seed_demo: bool) -> int:
    """Initialize SQLite schema and optionally seed offline lab CVE intelligence."""
    settings = get_settings()
    settings.ensure_directories()
    init_db()
    if not seed_demo:
        return 0

    records, mappings = get_offline_lab_seed()
    with get_session_factory()() as db, FeedManager(db=db, settings=settings) as fm:
        return fm.seed_offline_intel(records=records, cache_mappings=mappings)


def _open_browser_later(url: str, delay_seconds: float = 1.2) -> None:
    def _worker() -> None:
        time.sleep(delay_seconds)
        webbrowser.open(url)

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()


def main(argv: list[str] | None = None) -> None:
    """Entrypoint for starting the NetTrace local server."""
    args = build_parser().parse_args(argv)
    seeded = seed_demo_if_requested(args.seed_demo)
    if seeded:
        print(f"[NetTrace] Seeded {seeded} offline lab CVE entries into SQLite cache.")

    browser_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    url = f"http://{browser_host}:{args.port}/"
    print(f"[NetTrace] Web GUI available at {url}")
    print(f"[NetTrace] OpenAPI docs at http://{browser_host}:{args.port}/docs")

    if not args.no_browser:
        _open_browser_later(url)

    uvicorn.run(
        "app.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
    )


if __name__ == "__main__":
    main()
