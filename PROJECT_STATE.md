# NetTrace — Project State

**Project Title:** Automated Network Attack-Surface Mapping and Multi-Source Vulnerability Correlation Pipeline  
**Creator & Owner:** Vinam Pal  
**Workspace:** `D:\Projects\NetTrace`  
**Mode / Scope:** Strictly defensive network exposure assessment inside isolated, authorized VirtualBox lab networks. No automated exploitation or destructive scanning.

---

## Current Status
- **Active Phase:** Phase 5 Complete — Ready for Phase 6 (Launcher, Docs, Live Server & Lab Verification)
- **Last Updated:** 2026-12-05

## Environment Snapshot
- **OS:** Windows
- **Python:** `3.13.7` (`.venv` created and populated via `requirements.txt`)
- **Git:** `2.45.1.windows.1`
- **Nmap:** Not yet installed in `PATH` or default Program Files paths (live scanning requires Nmap + Npcap; XML upload and fixture tests work independently).

## Architecture Decisions
1. **Backend:** FastAPI + Pydantic v2 + SQLAlchemy 2.0 + SQLite (`data/nettrace.db`).
2. **Scanner:** Subprocess Nmap runner (`shell=False`, strictly allowlisted defensive profiles) + `defusedxml` parser, plus Nmap XML/JSON upload support.
3. **Threat Intelligence & Correlation:** Multi-source aggregator (`NVD API v2.0`, `CISA KEV`, `FIRST EPSS`, `Nmap NSE` metadata) with SQLite caching, cross-source deduplication, and `0–100` composite risk scoring.
4. **Historical Tracking:** Persistent `assets` + per-scan `host_snapshots` / `service_observations` + `findings` lifecycle (`NEW`, `PERSISTENT`, `REMEDIATED`, `REOPENED`) + `scan_deltas`.
5. **UI & Reporting:** Dark security operations dashboard (Jinja2 + modular JS + SVG charts) and automated HTML/PDF executive reporting.

## Module Inventory
- [x] `app/config.py` — Application settings & lab CIDR defaults
- [x] `app/core/exceptions.py` — Domain exceptions
- [x] `app/core/scope_guard.py` — Defensive target scope & CIDR authorization
- [x] `app/core/cpe.py` — Shared CPE 2.2/2.3 normalization & parsing
- [x] `app/db/session.py` — SQLAlchemy 2.0 engine & session management (WAL + foreign keys enabled)
- [x] `app/db/models.py` — Normalized relational ORM schema (8 tables)
- [x] `app/schemas/asset.py`, `app/schemas/scan.py` — Normalized scan/host/service DTOs & profile enums
- [x] `app/scanner/profiles.py` — Allowlisted defensive Nmap + safe NSE profiles
- [x] `app/scanner/nmap_runner.py` — Safe subprocess Nmap wrapper (`shell=False`, timeout controls)
- [x] `app/scanner/nmap_parser.py` — `defusedxml` XML & JSON scan parser + NSE CVE extractor
- [x] `app/schemas/intel.py` — Threat-intel DTOs (`CVEIntelRecord`, `KEVEntry`, `EPSSScore`, `FeedSyncResult`)
- [x] `app/intel/base.py`, `app/intel/nvd_client.py`, `app/intel/kev_client.py`, `app/intel/epss_client.py` — Multi-source threat-intel clients
- [x] `app/intel/feed_manager.py` — Cache-first SQLite aggregator (`CpeCveCache` + `Vulnerability` + `FeedSyncLog`)
- [x] `app/schemas/finding.py` — Correlated findings, risk tiers, lifecycle enums, & scan-delta DTOs
- [x] `app/correlation/risk_scorer.py` — Composite `0–100` risk scorer (CVSS + EPSS + KEV + exposure) & host attack-surface scoring
- [x] `app/correlation/correlator.py` — Multi-source CPE/NSE correlator & cross-source deduplicator
- [x] `app/correlation/delta_engine.py` — Historical finding lifecycle (`NEW`, `PERSISTENT`, `REMEDIATED`, `REOPENED`) & baseline scan diff engine
- [x] `app/intel/lab_seed.py` — Curated offline VirtualBox lab CVE seed pack
- [x] `app/services/pipeline.py` — End-to-end scan, upload, correlation, & delta orchestrator
- [x] `app/services/report_generator.py` — Jinja2 HTML, JSON, & PDF executive reporter (`WeasyPrint` + `xhtml2pdf` fallback)
- [x] `app/api/health.py`, `scans.py`, `assets.py`, `findings.py`, `feeds.py`, `reports.py` — Full REST API & dashboard telemetry
- [x] `app/web/templates/index.html`, `report.html`, `app/web/static/styles.css`, `app.js` — Dark SOC Web GUI dashboard
- [x] `app/main.py` — FastAPI entrypoint (static mount, API routers, browser UI & API docs)

## Test & Lint Verification
- **Phase 1 `pytest`:** `9 passed` (`tests/test_scope_guard.py`, `tests/test_db_health.py`)
- **Phase 2 `pytest`:** `18 passed` (added `tests/test_nmap_profiles_and_runner.py`, `tests/test_nmap_parser.py`, and VirtualBox lab XML fixtures)
- **Phase 3 `pytest`:** `22 passed` (added `tests/test_intel_feeds.py` with mocked NVD/KEV/EPSS HTTP & SQLite cache tests)
- **Phase 4 `pytest`:** `26 passed` (added `tests/test_risk_scorer.py`, `tests/test_correlator_and_delta.py`)
- **Phase 5 `pytest`:** `27 passed` (added `tests/test_api_and_reports.py` covering end-to-end upload, delta diff, KEV/remediated filters, Web GUI, HTML, JSON, and PDF export)
- **Latest `ruff check .`:** `All checks passed!`

## Upcoming Roadmap
- **Phase 6:** One-command launcher (`run.py`), `README.md`, live local server smoke test & VirtualBox lab verification

## Known Issues & Notes
- **FastAPI 0.165.1 + OpenTelemetry 1.46.0 compatibility:** `fastapi.telemetry._asgi` raises `TypeError` on `opentelemetry._logs.get_logger(...)` with `opentelemetry-api==1.46.0`. Fixed in `app/main.py` by disabling native FastAPI telemetry flags when supported.
- **Windows TestClient loopback:** Starlette `TestClient` starts an `asyncio` `ProactorEventLoop`, which binds a local `socketpair()` on Windows; run `pytest` outside restricted loopback sandboxes.
