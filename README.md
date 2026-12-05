# NetTrace

**Automated Network Attack-Surface Mapping and Multi-Source Vulnerability Correlation Pipeline**

NetTrace is a modular, strictly defensive security assessment web platform built with **FastAPI**, **SQLAlchemy 2.0**, **SQLite**, and **Nmap**. Designed to operate like a lightweight local assessment console (similar to Nessus), NetTrace orchestrates non-destructive discovery inside isolated VirtualBox labs, ingests Nmap XML/JSON scan artifacts, correlates multi-source threat intelligence (**NVD API v2.0**, **CISA KEV**, **FIRST EPSS**, and safe **NSE** metadata), deduplicates redundant findings, tracks historical scan-over-scan deltas, and exports audit-ready HTML/PDF/JSON reports.

> **Defensive Scope Notice:** NetTrace enforces strict target CIDR validation (`scope_guard.py`) and allowlisted non-destructive Nmap profiles. It is intended exclusively for authorized, isolated VirtualBox lab environments and performs **no** automated exploitation, brute-forcing, or destructive scanning.

---

## Key Features

- **Dual Scan Ingestion**: Run live defensive Nmap profiles (`discovery`, `quick_lab`, `standard_service`, `safe_nse_audit`) **or** upload existing Nmap `.xml` / normalized `.json` files safely via `defusedxml`.
- **Multi-Source Threat Intelligence Cache**: Correlates service CPE 2.3 identifiers and product/version strings against **NVD API v2.0**, **CISA KEV**, and **FIRST EPSS**, cached locally in SQLite for fast offline demos.
- **Cross-Source Deduplication**: Consolidates overlapping hits (e.g., CPE lookup + NSE output) into one canonical finding per `(asset, port, protocol, CVE)` with source attribution tags.
- **Composite Risk Scoring (`0–100`)**: Combines CVSS severity, EPSS exploitation likelihood, CISA KEV active-exploitation status, port exposure context, and match confidence.
- **Historical Delta Tracking**: Tracks finding lifecycle states (`NEW`, `PERSISTENT`, `REOPENED`, `REMEDIATED`) and computes baseline-vs-current port and CVE diffs (`scan_deltas`).
- **Dark SOC Web GUI & Executive PDF Reports**: Interactive browser dashboard (`/` and `/dashboard`) plus downloadable Jinja2 HTML, PDF (`WeasyPrint` with pure-Python `xhtml2pdf` fallback), and JSON reports.

---

## Quick Start (Windows)

```powershell
git clone https://github.com/VinamPal/NetTrace.git
cd NetTrace

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Launch local Web GUI and seed offline demo CVE intelligence
python run.py --seed-demo
```

Open **http://127.0.0.1:8000/** in your browser (or **http://127.0.0.1:8000/docs** for Swagger API docs).  
*(For live scanning directly from Windows, install [Nmap](https://nmap.org/download.html) + Npcap; XML upload works without Nmap installed locally.)*

---

## Quick Start (Kali Linux / VirtualBox Lab)

Nmap is preinstalled on Kali Linux, so live scanning against your VirtualBox Host-Only subnet (`192.168.56.0/24`) works out of the box:

```bash
git clone https://github.com/VinamPal/NetTrace.git
cd NetTrace

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional: install WeasyPrint for GTK-native PDF rendering on Linux
# sudo apt install -y weasyprint

# Start NetTrace locally (or use --host 0.0.0.0 to reach from host browser)
python3 run.py --seed-demo
```

---

## VirtualBox Lab Demo Workflow

1. **Configure Lab Scope** (optional): Copy `.env.example` to `.env` and adjust `NETTRACE_ALLOWED_CIDRS` (default: `192.168.56.0/24,10.0.2.0/24,127.0.0.1/32`).
2. **Prepare Threat Intel**: Open **Threat Feeds** in the Web GUI and click **Seed Offline Lab Intel** (for isolated offline VirtualBox demos) or **Sync Live CISA KEV** (when internet access is available).
3. **Run or Upload Baseline Scan**: Go to **Scans → + New Scan / Upload XML** and either run a defensive Nmap scan against your lab target or upload `tests/fixtures/lab_scan_v1.xml`.
4. **Verify Historical Deltas**: Upload `tests/fixtures/lab_scan_v2.xml` (which simulates closing ports `21`, `443`, `8080` and opening `3306`) and click **Delta** in **History & Deltas** to view newly exposed ports and verified remediations.
5. **Export Executive Report**: Open **Reports** and download the **PDF**, **HTML**, or **JSON** executive assessment report.

---

## Core API Endpoints (`/api/v1`)

| Endpoint | Description |
| :--- | :--- |
| `GET /api/v1/health` | Database connectivity, Nmap availability, & active CIDR scope |
| `GET /api/v1/dashboard/summary` | Aggregated KPIs, 3-stage prioritization funnel, telemetry, & headline CVEs |
| `POST /api/v1/scans` | Validate scope and queue a defensive background Nmap scan |
| `POST /api/v1/scans/upload` | Upload Nmap `.xml` or `.json` file for parsing & correlation |
| `GET /api/v1/scans/{id}/delta` | Compare scan against baseline (`?baseline_scan_id=` optional) |
| `GET /api/v1/assets` | Persistent host inventory & attack-surface scores |
| `GET /api/v1/findings` | Deduplicated CVEs filterable by tier, lifecycle, KEV, & search |
| `POST /api/v1/feeds/sync-kev` | Sync CISA KEV catalog into local SQLite cache |
| `GET /api/v1/reports/{id}?format=pdf` | Export executive assessment report (`pdf`, `html`, or `json`) |

---

## Running Tests & Linter

```powershell
pytest
ruff check .
```

---

## License & Copyright

Copyright &copy; 2026 **Vinam Pal**. All Rights Reserved.

This software and all accompanying source files, templates, and documentation are proprietary intellectual property protected under copyright law. See [LICENSE](LICENSE) for full terms.
