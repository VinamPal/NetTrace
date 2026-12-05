# MINOR PROJECT REPORT

<div align="center">

**Shivalik College of Engineering**  
*(Affiliated to Veer Madho Singh Bhandari Uttarakhand Technical University, Dehradun)*

**DEPARTMENT OF COMPUTER SCIENCE & ENGINEERING**

**MINOR PROJECT REPORT**  
**ON**  
**“AUTOMATED NETWORK ATTACK-SURFACE MAPPING AND MULTI-SOURCE VULNERABILITY CORRELATION PIPELINE (NETTRACE)”**

*Submitted in partial fulfilment of the requirements for the award of the degree of*  
**BACHELOR OF TECHNOLOGY**  
*in*  
**COMPUTER SCIENCE & ENGINEERING**

**Veer Madho Singh Bhandari Uttarakhand Technical University, Dehradun**

**Submitted By**  
`[Student Name(s)]`  
`[Roll Number(s) / University ID(s)]`

**Under the Guidance of**  
`[Name and Designation of Project Guide]`

**Academic Session:** `2026–27`  
**Dehradun, Uttarakhand**

</div>

---

## CERTIFICATE

This is to certify that the minor project report entitled **“Automated Network Attack-Surface Mapping and Multi-Source Vulnerability Correlation Pipeline (NetTrace)”** is a bonafide record of the work carried out by `[Student Name(s)]`, bearing Roll Number(s) `[________________]`, of B.Tech Computer Science & Engineering, Shivalik College of Engineering, Dehradun (Affiliated to Veer Madho Singh Bhandari Uttarakhand Technical University, Dehradun), during the academic session `2026–27`, under my supervision and guidance.

To the best of my knowledge, the work presented in this report has been completed by the student(s) and has not been submitted, either in part or in full, for the award of any other degree or diploma.

| Project Guide | Project Coordinator | Head of Department |
| :--- | :--- | :--- |
| Name: ________________________ | Name: ________________________ | Name: ________________________ |
| Signature: ____________________ | Signature: ____________________ | Signature: ____________________ |
| Date: _________________________ | Date: _________________________ | Date: _________________________ |

Department of Computer Science & Engineering  
Shivalik College of Engineering, Dehradun  
*(Affiliated to Veer Madho Singh Bhandari Uttarakhand Technical University, Dehradun)*

---

## DECLARATION

### STUDENT DECLARATION

I/We hereby declare that the project work presented in this report entitled **“Automated Network Attack-Surface Mapping and Multi-Source Vulnerability Correlation Pipeline (NetTrace)”** is my/our original work carried out under the guidance of `[Guide Name]`. The work has not been copied from any other source without appropriate acknowledgement, and all sources of information used in this report have been duly cited and referenced.

I/We understand that any violation of academic integrity, including plagiarism or fabrication of results, may lead to action as per the rules of Veer Madho Singh Bhandari Uttarakhand Technical University, Dehradun and Shivalik College of Engineering.

**Place:** `[________________]`  
**Date:** `[________________]`

**Student Name(s) and Signature(s):**  
1. ____________________________________  
2. ____________________________________  
3. ____________________________________  

---

## ACKNOWLEDGEMENT

I/We express sincere gratitude to Shivalik College of Engineering, Dehradun (Affiliated to Veer Madho Singh Bhandari Uttarakhand Technical University, Dehradun) and the Department of Computer Science & Engineering for providing the facilities and academic environment required to complete this minor project.

I/We am/are thankful to `[Guide Name]`, for valuable guidance, constructive feedback, and continuous support throughout the project. I/We also acknowledge the support of faculty members, technical staff, classmates, and family.

`[Students may personalise this section by mentioning specific contributions and support received.]`

---

## ABSTRACT

Enterprise and laboratory networks continuously expand with virtual machines, dynamic endpoints, and heterogeneous exposed services. Traditional vulnerability auditing workflows often depend on isolated reconnaissance tools that generate unstandardized XML or text logs, produce redundant alerts across overlapping scans, lack baseline-to-current change visibility, and require time-consuming manual report drafting.

This project presents **NetTrace**, a modular, strictly defensive network assessment pipeline and local web console built with **FastAPI**, **SQLAlchemy 2.0**, **SQLite**, and **Nmap**. NetTrace enforces strict target CIDR authorization (`scope_guard`) for isolated VirtualBox lab networks, orchestrates non-destructive Nmap discovery profiles (`-sn`, `-sT`, `-sV`, and read-only informational NSE scripts) alongside `defusedxml`-safe XML/JSON artifact ingestion, and normalizes CPE 2.2 identifiers into canonical CPE 2.3 strings. Discovered services are correlated across multiple threat-intelligence sources—**NIST NVD API v2.0**, the **CISA Known Exploited Vulnerabilities (KEV)** catalog, **FIRST Exploit Prediction Scoring System (EPSS)** scores, and NSE CVE metadata—using a local SQLite cache for offline lab reproducibility. Overlapping detections per `(asset, port, protocol, CVE)` are consolidated into canonical findings ranked by a composite `0–100` risk score, tracked across recurring scans (`NEW`, `PERSISTENT`, `REOPENED`, `REMEDIATED`), visualized in a dark security operations dashboard, and exported as HTML, JSON, and PDF executive reports.

All implemented modules were verified through an automated 29-test `pytest` suite, `ruff` static linting, and a live Uvicorn HTTP smoke test on controlled VirtualBox lab XML fixtures, demonstrating sub-second offline correlation (`427.80 ms` for baseline scan v1 and `418.06 ms` for follow-up scan v2) and accurate remediation delta detection.

**Keywords:** Network attack-surface mapping, vulnerability correlation, CPE 2.3, CVSS, CISA KEV, FIRST EPSS, Nmap, FastAPI, defensive security automation.

---

## TABLE OF CONTENTS

| Chapter / Section | Title | Page No. |
| :--- | :--- | :--- |
| | Certificate | |
| | Declaration | |
| | Acknowledgement | |
| | Abstract | |
| **1** | **Introduction** | |
| **2** | **Literature Review** | |
| **3** | **Problem Statement and Objectives** | |
| **4** | **Proposed Methodology** | |
| **5** | **System Design and Architecture** | |
| **6** | **Implementation** | |
| **7** | **Results and Discussion** | |
| **8** | **Conclusion and Future Scope** | |
| | References | |
| | Appendix | |

---

## LIST OF FIGURES

| Figure No. | Figure Title | Page No. |
| :--- | :--- | :--- |
| 1.1 | Overall NetTrace project workflow | |
| 4.1 | Proposed correlation, deduplication, and delta methodology flowchart | |
| 5.1 | NetTrace modular system architecture | |
| 5.2 | NetTrace actor and system use-case diagram | |
| 5.3 | Level-1 Data Flow Diagram (DFD) | |
| 7.1 | Composite risk scores across correlated VirtualBox lab findings | |
| 7.2 | NetTrace Dark SOC Web GUI and PDF executive report output | |

---

## LIST OF TABLES

| Table No. | Table Title | Page No. |
| :--- | :--- | :--- |
| 2.1 | Comparison of related research studies and vulnerability standards | |
| 4.1 | Controlled lab fixture and threat-intelligence seed dataset description | |
| 4.2 | Composite risk scoring weight allocation | |
| 5.1 | Core NetTrace module descriptions | |
| 5.2 | Relational database schema summary (9 SQLite tables) | |
| 6.1 | Software and hardware environment specifications | |
| 7.1 | Pipeline evaluation metrics on controlled lab fixtures | |
| 7.2 | Correlated findings, cross-source deduplication, and lifecycle transitions | |

---

## CHAPTER 1
## INTRODUCTION

### 1.1 Background
Modern network infrastructures consist of interconnected physical hosts, virtual machines, containerized services, and legacy appliances. Every listening TCP/UDP port and running software component expands the network's **attack surface**—the set of entry points, protocols, and exposed services reachable by potential adversaries. Systematic vulnerability assessment requires discovering active hosts, fingerprinting exposed services, normalizing product identifiers using standards such as Common Platform Enumeration (CPE), matching them against Common Vulnerabilities and Exposures (CVE) databases, and prioritizing remediation before exposures are exploited.

### 1.2 Motivation
Security teams and students conducting defensive lab audits frequently run standalone tools such as Nmap, collect raw XML or terminal logs, and manually search NVD or advisory feeds for matching CVEs. That manual workflow breaks down as asset counts grow: raw banners lack immediate threat context, identical CVEs reported by multiple scripts clutter triage queues, static CVSS scores alone do not reflect active real-world exploitation (such as CISA KEV status or EPSS probability), and tracking whether a previous vulnerability was truly patched requires side-by-side manual log diffing. Automating the path from target discovery to prioritized, delta-aware executive reporting removes operational friction while keeping assessment strictly defensive.

### 1.3 Existing System
Conventional assessment workflows generally fall into two categories:
1. **Isolated Command-Line Scanning**: Tools such as Nmap and individual NSE scripts output unstructured text or standalone XML files per scan without persistent historical asset state, multi-source threat enrichment (KEV/EPSS), or executive PDF reporting.
2. **Heavyweight Commercial Scanners**: Enterprise platforms provide rich correlation but often require proprietary licensing, heavyweight agents, or opaque scoring logic unsuitable for lightweight academic research and modular customization.

### 1.4 Need for the Proposed System
There is a clear need for an open, transparent, modular assessment platform that:
- Enforces strict authorized lab CIDR guardrails before scanning.
- Supports both live non-destructive Nmap execution and offline XML/JSON artifact ingestion.
- Correlates multiple authoritative feeds (**NVD**, **CISA KEV**, **FIRST EPSS**, and **NSE** metadata) with local caching.
- Deduplicates redundant findings across scans and sources.
- Tracks remediation deltas across baseline and follow-up scans.
- Renders both an interactive local Web GUI and audit-ready PDF/HTML reports.

### 1.5 Scope
NetTrace operates strictly as a **defensive exposure assessment and vulnerability correlation platform** inside isolated, authorized VirtualBox lab subnets (`192.168.56.0/24`, `10.0.2.0/24`, `127.0.0.1/32` by default). Specifically, the implemented system covers:
- Target IP/CIDR validation and private-network enforcement (`scope_guard`).
- Allowlisted, non-destructive Nmap scan profiles (`discovery`, `quick_lab`, `standard_service`, `safe_nse_audit`) and XXE-safe XML/JSON upload ingestion.
- CPE 2.2-to-2.3 normalization, SQLite-cached multi-source threat correlation, cross-source deduplication, and `0–100` composite risk scoring.
- Persistent asset tracking, finding lifecycle reconciliation, scan-over-scan deltas, a local FastAPI-served Web GUI, and HTML/JSON/PDF report generation.
- **Explicit Exclusion**: Automated exploitation, payload delivery, brute-forcing, denial-of-service checks, and scanning of unauthorized external networks are strictly excluded.

```mermaid
flowchart LR
    A["Authorized Lab CIDR / XML Upload"] --> B["Scope Guard & Defensive Scanner"]
    B --> C["defusedxml Parser & CPE 2.3 Normalizer"]
    C --> D["Multi-Source Threat Cache (NVD / KEV / EPSS)"]
    D --> E["Correlator, Deduplicator & Risk Scorer"]
    E --> F["SQLite Persistence & Delta Engine"]
    F --> G["Dark SOC Web GUI & HTML/PDF Reports"]
```
*Figure 1.1: Overall NetTrace project workflow*

### 1.6 Organisation of the Report
Chapter 1 introduces NetTrace and its defensive scope. Chapter 2 reviews foundational literature and vulnerability standards. Chapter 3 defines the problem statement, objectives, and system requirements. Chapter 4 details the methodology, correlation pipeline, and scoring model. Chapter 5 presents the modular software architecture and SQLite schema. Chapter 6 documents module implementation and code structure. Chapter 7 reports verified experimental and test results, and Chapter 8 concludes with limitations and future enhancements.

---

## CHAPTER 2
## LITERATURE REVIEW

### 2.1 Introduction
Automated vulnerability management rests on four research and standardization pillars: formal attack-surface quantification, standardized product naming (CPE), severity and exploitation-likelihood scoring (CVSS and EPSS), and empirical quality analysis of public vulnerability feeds.

### 2.2 Review of Existing Studies

| Author / Year | Method / Standard | Domain / Data Source | Reported Findings | Research Gap / Limitation |
| :--- | :--- | :--- | :--- | :--- |
| Manadhata & Wing (2011) [1] | I/O-automata formal attack-surface metric (`methods`, `channels`, `data items`) | Enterprise & open-source C/Java software systems | Quantifies relative security posture across software versions via entry/exit exposure | Focuses on code/API-level software surfaces rather than live network port/CVE correlation |
| Mell, Scarfone & Romanosky (2006) [2] | Common Vulnerability Scoring System (CVSS) | Public IT vulnerabilities across vendor advisories | Establishes standardized Base, Temporal, and Environmental severity scoring (`0–10`) | Measures potential technical impact rather than live network exploitation probability |
| Cheikes, Waltermire & Scarfone (2011) [3] | CPE 2.3 Naming Specification (NISTIR 7695) | IT hardware, OS, and application product dictionaries | Defines machine-readable URI/formatted string bindings for automated product matching | Requires normalization from legacy CPE 2.2 (`cpe:/...`) banners emitted by network scanners |
| Dong et al. (2019) [4] | Cross-source vulnerability report inconsistency detection | NVD, CVE, and public security advisories | Demonstrated measurable version and CPE inconsistencies across public vulnerability feeds | Highlights risk of relying on a single feed without multi-source correlation |
| Jacobs et al. (2019, 2023) [5] | Exploit Prediction Scoring System (EPSS) | CVE attributes + real-world exploitation telemetry | Estimates daily empirical exploitation probability (`0–1`) outperforming static CVSS triage alone | Requires combining with asset exposure context and confirmed exploitation lists (e.g., CISA KEV) |

### 2.3 Comparative Analysis
Across the reviewed works, two clear themes emerge. First, **attack-surface measurement** [1] and **CPE product naming** [3] provide structured abstractions for representing exposed software components, yet network scanners frequently output legacy CPE 2.2 tags or incomplete product banners that require normalization prior to lookup. Second, **CVSS severity alone** [2] is insufficient for operational prioritization because high-CVSS flaws without known exploits often remain less urgent than actively exploited flaws; combining **EPSS probability** [5] with multi-source corroboration addresses the single-feed inconsistencies highlighted by Dong et al. [4].

### 2.4 Research Gap / Proposed Enhancements
Existing lightweight student or lab tools typically perform only single-source Nmap-to-CVSS lookups without:
1. Cross-source deduplication when both NSE scripts and CPE lookups detect the same CVE.
2. Composite scoring that blends CVSS severity, EPSS probability, CISA KEV active-exploitation status, and port exposure context.
3. Persistent baseline-to-current historical delta tracking (`NEW`, `PERSISTENT`, `REOPENED`, `REMEDIATED`) inside a modular FastAPI + SQLite pipeline.

NetTrace directly addresses these gaps within a transparent, testable architecture.

### 2.5 Chapter Summary
The literature establishes that accurate defensive vulnerability assessment requires combining normalized attack-surface discovery, multi-source threat intelligence (CVSS + EPSS + KEV), and consistent historical state tracking.

---

## CHAPTER 3
## PROBLEM STATEMENT AND OBJECTIVES

### 3.1 Problem Statement
Security analysts and lab administrators face four recurring bottlenecks when performing network vulnerability assessments using standalone scanners:
1. **Data Fragmentation**: Raw Nmap XML/text logs and external CVE/KEV/EPSS feeds exist in separate formats without unified relational storage.
2. **Alert Redundancy**: Re-scanning targets or combining multiple detection sources (e.g., CPE matching and NSE script hits) produces duplicate findings for identical `(host, port, CVE)` tuples.
3. **Lack of Historical Delta Tracking**: Manual workflows struggle to compare current exposure against an earlier baseline to verify remediated vulnerabilities or newly exposed ports.
4. **Manual Reporting Overhead**: Compiling readable executive summaries, prioritized remediation tables, and PDF deliverables manually consumes substantial time.

### 3.2 Project Objectives
1. To enforce strict defensive target validation (`scope_guard`) restricting live scanning to authorized isolated VirtualBox lab subnets.
2. To automate non-destructive Nmap discovery and support safe `defusedxml`-based Nmap XML and JSON artifact ingestion.
3. To normalize service banners and legacy CPE 2.2 identifiers into canonical CPE 2.3 records stored in a relational SQLite schema via SQLAlchemy 2.0.
4. To implement a cache-first multi-source threat-intelligence layer integrating **NVD API v2.0**, **CISA KEV**, and **FIRST EPSS** with offline lab seeding support.
5. To deduplicate findings across sources and scans, compute composite `0–100` risk scores, and maintain historical scan-over-scan deltas (`NEW`, `PERSISTENT`, `REOPENED`, `REMEDIATED`).
6. To expose a REST API, a Nessus-style local Web GUI dashboard, and automated HTML/JSON/PDF executive report exports.

### 3.3 Functional Requirements
- **FR-1**: Validate target IP/CIDR inputs against `NETTRACE_ALLOWED_CIDRS`, private/loopback restrictions, host-count caps, and flag-injection checks.
- **FR-2**: Launch allowlisted defensive Nmap profiles asynchronously (`discovery`, `quick_lab`, `standard_service`, `safe_nse_audit`) or upload `.xml`/`.json` scan files.
- **FR-3**: Parse host status, OS guesses, open ports, service versions, CPE strings, and read-only NSE metadata safely without XML entity expansion (XXE).
- **FR-4**: Correlate services against SQLite-cached or live NVD, CISA KEV, and FIRST EPSS feeds and deduplicate by `(asset, port, protocol, cve_id)`.
- **FR-5**: Compare any completed scan against a prior baseline scan to report new hosts, newly opened/closed ports, and newly discovered/remediated CVEs.
- **FR-6**: Provide filterable Web GUI views, OpenAPI documentation (`/docs`), and one-click HTML, JSON, and PDF executive reports.

### 3.4 Non-Functional Requirements
- **Security & Defensive Safety**: Zero `shell=True` subprocess execution, XXE protection via `defusedxml`, and zero exploitation/brute-force payloads.
- **Portability**: Cross-platform Python execution (`pathlib.Path`, relative SQLite URLs) supporting both Windows development and Kali Linux VirtualBox deployment.
- **Offline Lab Reliability**: Local SQLite caching (`cpe_cve_cache`, `vulnerabilities`) and offline seed support so VirtualBox lab demonstrations operate without external internet dependency.
- **Maintainability & Verification**: Strict type validation (`Pydantic v2`), modular package separation, `ruff` linting compliance, and automated `pytest` coverage.

### 3.5 Feasibility Study
- **Technical Feasibility**: Built on mature open-source Python libraries (`FastAPI`, `SQLAlchemy`, `defusedxml`, `httpx`, `Jinja2`, `xhtml2pdf` / `WeasyPrint`) and standard `Nmap` XML output, requiring no proprietary licenses.
- **Operational Feasibility**: Runs locally like a lightweight Nessus console via `python run.py --seed-demo` and manages all workflows through a browser UI.
- **Economic Feasibility**: Zero software licensing cost; relies entirely on open-source tooling and freely accessible public vulnerability standards (NIST NVD, CISA KEV, FIRST EPSS).

### 3.6 Chapter Summary
This chapter defined the operational bottlenecks NetTrace solves, established measurable functional and non-functional requirements, and confirmed technical, operational, and economic feasibility.

---

## CHAPTER 4
## PROPOSED METHODOLOGY

### 4.1 Overview
NetTrace implements a six-stage end-to-end defensive pipeline:
1. **Target Authorization**: `scope_guard.py` validates target IPs/CIDRs and rejects unauthorized or flag-like inputs.
2. **Reconnaissance / Artifact Ingestion**: `nmap_runner.py` executes an allowlisted defensive Nmap profile (`-oX -`), or `ingest_scan_file()` accepts an uploaded `.xml`/`.json` scan artifact.
3. **Safe Parsing & Normalization**: `nmap_parser.py` parses XML using `defusedxml`, selects the highest-accuracy OS guess, extracts NSE metadata/CVEs, and converts legacy CPE 2.2 tags (`cpe:/a:vendor:product:version`) into 13-segment CPE 2.3 strings via `app/core/cpe.py`.
4. **Cache-First Multi-Source Threat Enrichment**: `FeedManager` checks SQLite `cpe_cve_cache` and `vulnerabilities` (within `feed_cache_ttl_hours`) before querying NVD API v2.0, overlaying CISA KEV flags, and enriching FIRST EPSS probabilities.
5. **Correlation, Deduplication & Composite Scoring**: `correlator.py` merges duplicate `(host, port, protocol, CVE)` hits across CPE lookups and NSE scripts, while `risk_scorer.py` calculates composite risk (`0–100`) and host attack-surface scores.
6. **Lifecycle Reconciliation, Delta Computation & Reporting**: `delta_engine.py` updates persistent finding states (`NEW`, `PERSISTENT`, `REOPENED`, `REMEDIATED`), persists `scan_deltas`, and feeds both the Web GUI and `report_generator.py`.

### 4.2 Dataset and Seed Description
NetTrace evaluates real Nmap XML schemas and curated threat-intelligence metadata rather than synthetic ML training splits:

| Parameter | Description |
| :--- | :--- |
| **Controlled Scan Fixtures** | `tests/fixtures/lab_scan_v1.xml` (baseline) and `lab_scan_v2.xml` (follow-up) representing an isolated 2-host VirtualBox lab (`192.168.56.101`, `192.168.56.102`) in Nmap `7.95` `-oX` XML format |
| **Offline Lab Seed Catalog** | Curated 6-CVE pack (`app/intel/lab_seed.py`) covering `CVE-2011-2523`, `CVE-2014-0160`, `CVE-2008-1657`, `CVE-2012-2122`, `CVE-2010-2075`, and `CVE-2022-42252` mapped to 6 CPE 2.3 service keys |
| **Live Remote Threat Feeds** | NIST NVD CVE API v2.0, CISA Known Exploited Vulnerabilities JSON catalog, and FIRST EPSS v1 API |
| **Supported Input Formats** | Nmap XML (`<nmaprun>`), normalized JSON scan schema, and live Nmap subprocess stdout XML |

*Table 4.1: Controlled lab fixture and threat-intelligence dataset description*

### 4.3 Data Normalization and Deduplication
- **CPE Normalization (`normalize_cpe_to_23`)**: Converts legacy `cpe:/part:vendor:product:version` URIs into canonical `cpe:2.3:part:vendor:product:version:update:*:*:*:*:*:*` format so Nmap outputs align directly with NVD CPE dictionaries.
- **Cross-Source Deduplication**: Detections are keyed by `(ip_address, port, protocol, cve_id)`. If both CPE lookup (`nvd`) and an NSE `<script>` tag (`nmap_nse`) identify the same vulnerability (for example, `CVE-2014-0160` on port `443/tcp`), `correlator.py` merges them into one canonical finding with combined `sources` and `match_method = "multi_source_confirmed"`.

### 4.4 Composite Risk Scoring Model
To overcome the limitations of static CVSS sorting, `compute_composite_risk()` in `app/correlation/risk_scorer.py` computes an explainable `0.0–100.0` score:

| Risk Factor | Maximum Weight | Formula / Rule |
| :--- | :--- | :--- |
| **CVSS Base Score** | `55.0` points | `(cvss_v3_score / 10.0) × 55.0` (defaults to `5.0` if unscored) |
| **FIRST EPSS Probability** | `20.0` points | `epss_score × 20.0` (`0.0` if unavailable) |
| **CISA KEV Active Exploitation** | `15.0` points | `+15.0` when `is_kev == True` |
| **Port Exposure & Match Confidence** | `10.0` points | `6.0` for high-exposure ports (`21, 22, 23, 25, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443`) else `3.0`, plus `match_confidence × 4.0` |

*Table 4.2: Composite risk scoring weight allocation*

Priority tiers map from the composite score as: `CRITICAL` (`score >= 80.0`, or `is_kev and score >= 65.0`), `HIGH` (`>= 60.0`), `MEDIUM` (`>= 35.0`), `LOW` (`> 0.0`), and `INFO` (`0.0`). Host-level attack-surface scores combine open-port exposure (`min(20.0, open_port_count × 2.5)`), peak finding risk (`0.70 × max_score`), and bounded finding volume (`min(15.0, (n - 1) × 2.5)`).

### 4.5 Historical Lifecycle & Delta Reconciliation
Across recurring scans, `reconcile_findings_lifecycle()` maintains four states per unique `(asset_id, port, protocol, cve_id)`:
- `NEW`: First observed in the current scan.
- `PERSISTENT`: Still open and vulnerable across consecutive scans.
- `REMEDIATED`: Previously active on a scanned asset, no longer present on open ports in the current scan.
- `REOPENED`: Previously `REMEDIATED`, observed again in a subsequent scan.

`compute_and_store_scan_delta()` compares the current scan against either an explicit `baseline_scan_id` or the most recent prior completed scan to record `new_hosts`, `removed_hosts`, `new_ports`, `closed_ports`, and categorized finding lists.

### 4.6 Evaluation Metrics
System verification uses:
- **Pipeline Latency (ms)**: Wall-clock execution time for XML parsing, multi-source correlation, SQLite persistence, and delta computation.
- **Deduplication Ratio**: Reduction from `raw_detections` to unique `deduplicated_findings`.
- **Delta Accuracy**: Exact recall of newly opened ports, closed ports, and transitioned `REMEDIATED`/`REOPENED` CVEs across `lab_scan_v1.xml` → `lab_scan_v2.xml`.
- **Automated Test & Lint Pass Rate**: Percentage of passing `pytest` unit/integration tests and `ruff` lint checks.

### 4.7 Methodology Flowchart

```mermaid
flowchart TD
    S(["Start Assessment"]) --> I{"Input Mode"}
    I -- "Live Nmap" --> G["Validate Target via scope_guard"]
    G --> N["Execute Defensive Nmap (-oX -)"]
    I -- "File Upload" --> V["Validate Private/Lab Scope"]
    N --> P["Parse XML via defusedxml & Normalize CPE 2.3"]
    V --> P
    P --> F["Query SQLite Cache / NVD / KEV / EPSS"]
    F --> C["Correlate & Deduplicate by (Host, Port, Proto, CVE)"]
    C --> R["Compute Composite Risk (0-100) & Host Score"]
    R --> D["Reconcile Lifecycle & Compute Baseline Delta"]
    D --> DB[("Persist to SQLite")]
    DB --> OUT["Serve Web GUI & Export HTML / JSON / PDF"]
```
*Figure 4.1: Proposed correlation, deduplication, and delta methodology flowchart*

### 4.8 Chapter Summary
This methodology connects safe network enumeration with cache-first multi-source threat intelligence, mathematical risk scoring, cross-source deduplication, and stateful baseline diffing.

---

## CHAPTER 5
## SYSTEM DESIGN AND ARCHITECTURE

### 5.1 System Architecture
NetTrace adopts a layered modular architecture inside a single FastAPI application (`app/`), separating HTTP routing (`api/`), defensive guardrails (`core/`), scanning (`scanner/`), threat-intel providers (`intel/`), correlation and scoring (`correlation/`), orchestration and PDF export (`services/`), persistence (`db/`), and presentation (`web/`).

```mermaid
flowchart TB
    UI["Browser Web GUI (/) & Swagger (/docs)"] --> API["FastAPI REST Layer (/api/v1)"]
    API --> ORCH["Pipeline Orchestrator (app/services/pipeline.py)"]
    ORCH --> GUARD["Scope Guard (app/core/scope_guard.py)"]
    ORCH --> SCAN["Nmap Runner & defusedxml Parser (app/scanner/)"]
    ORCH --> CORR["Correlator, Risk Scorer & Delta Engine (app/correlation/)"]
    CORR --> INTEL["FeedManager: NVD / CISA KEV / FIRST EPSS (app/intel/)"]
    ORCH --> DB[("SQLite + SQLAlchemy 2.0 ORM (app/db/)")]
    API --> REP["Executive Report Generator: Jinja2 + WeasyPrint/xhtml2pdf (app/services/)"]
    REP --> DB
```
*Figure 5.1: NetTrace modular system architecture*

### 5.2 Use-Case Diagram

```mermaid
flowchart LR
    U(["Security Analyst / Lab Student"])
    U --> UC1["Seed or Sync Threat Feeds (NVD/KEV/EPSS)"]
    U --> UC2["Launch Defensive Nmap Scan (Lab CIDR)"]
    U --> UC3["Upload Nmap XML / JSON Scan Artifact"]
    U --> UC4["Inspect Prioritization Funnel & Attack Surface"]
    U --> UC5["Filter Deduplicated CVEs & View Remediation"]
    U --> UC6["Compare Historical Baseline Deltas"]
    U --> UC7["Export Executive PDF / HTML / JSON Report"]
```
*Figure 5.2: NetTrace actor and system use-case diagram*

### 5.3 Data Flow Diagram (Level 1)

```mermaid
flowchart LR
    User(["User / Analyst"]) -- "Target CIDR or XML File" --> P1["1.0 Scope & Input Validation"]
    P1 -- "Authorized Scope / Parsed DTOs" --> P2["2.0 Nmap Execution & Parsing"]
    P2 -- "Normalized Host/Port/CPE" --> P3["3.0 Multi-Source Enrichment"]
    Feeds(["NVD / KEV / EPSS"]) -- "CVSS, KEV, EPSS JSON" --> P3
    P3 <--> D1[("D1: Vulnerabilities & CPE Cache")]
    P3 -- "Enriched Records" --> P4["4.0 Deduplication, Risk & Delta Engine"]
    P4 <--> D2[("D2: Scans, Assets, Snapshots, Findings, Deltas")]
    D2 --> P5["5.0 Dashboard & Report Renderer"]
    P5 -- "Dark SOC UI / PDF / HTML / JSON" --> User
```
*Figure 5.3: Level-1 Data Flow Diagram (DFD)*

### 5.4 Module Description

| Module | Description | Input | Output |
| :--- | :--- | :--- | :--- |
| `app/core/scope_guard.py` | Validates lab CIDRs, private IP policy, host caps, and flag safety | Raw target string + config | `ValidatedScope` or `ScopeViolationError` |
| `app/scanner/profiles.py` & `nmap_runner.py` | Builds allowlisted defensive Nmap commands and runs `subprocess` (`shell=False`) | `ValidatedScope` + profile | Raw Nmap XML bytes |
| `app/scanner/nmap_parser.py` & `core/cpe.py` | Parses XML via `defusedxml`, extracts NSE CVEs, normalizes CPE 2.2 → 2.3 | XML / JSON bytes | `ParsedScanResult` DTO |
| `app/intel/feed_manager.py` | Cache-first lookup and sync across NVD v2.0, CISA KEV, and FIRST EPSS | CPE / keyword / CVE list | `CVEIntelRecord` list |
| `app/correlation/correlator.py` & `risk_scorer.py` | Deduplicates findings across sources and computes `0–100` composite scores | `ParsedScanResult` + `FeedManager` | `CorrelationBatchResult` |
| `app/correlation/delta_engine.py` | Reconciles lifecycle states and diffs baseline vs. current scans | `ScanJob` + findings | `ScanDeltaSummary` |
| `app/services/report_generator.py` | Populates `report.html` via Jinja2 and exports PDF via WeasyPrint/`xhtml2pdf` | `scan_id` + DB session | HTML, JSON, or PDF bytes |

*Table 5.1: Core NetTrace module descriptions*

### 5.5 Database Schema Design
SQLite operates with `PRAGMA foreign_keys=ON` and `PRAGMA journal_mode=WAL` across 9 relational ORM tables defined in `app/db/models.py`:

| Table Name | Purpose | Key Relationships / Constraints |
| :--- | :--- | :--- |
| `scan_jobs` | Tracks live scans and uploaded artifacts | Self-referential `baseline_scan_id` FK |
| `assets` | Persistent host identity across scans | Unique `ip_address` |
| `host_snapshots` | Per-scan host state, OS guess, & attack-surface score | FKs → `scan_jobs.id`, `assets.id` |
| `service_observations` | Per-snapshot open ports, versions, CPE 2.3, & NSE metadata | FKs → `host_snapshots.id`, `assets.id` |
| `vulnerabilities` | Canonical cached CVE intelligence (CVSS, KEV, EPSS) | PK `cve_id` |
| `findings` | Deduplicated vulnerability findings & lifecycle status | Unique `(asset_id, port, protocol, cve_id)` |
| `scan_deltas` | Materialized baseline-vs-current port & CVE diff summary | Unique `scan_id` FK, `baseline_scan_id` FK |
| `feed_sync_logs` | Audit history of NVD, KEV, EPSS, and offline seed runs | Indexed `source` |
| `cpe_cve_cache` | Offline SQLite cache mapping CPE/keyword keys to CVE IDs | Unique `cache_key` |

*Table 5.2: Relational database schema summary (9 SQLite tables)*

### 5.6 Chapter Summary
NetTrace's layered separation of scanner, threat cache, correlation engine, relational storage, and UI/reporting enables clean independent testing and cross-platform execution.

---

## CHAPTER 6
## IMPLEMENTATION

### 6.1 Development Environment and Requirements

| Category | Specification |
| :--- | :--- |
| **Development Hardware** | `[Specify Host Processor, RAM, and Available Storage]` |
| **Operating System** | Windows (development & testing); Kali Linux / Ubuntu compatible (VirtualBox lab deployment) |
| **Programming Language** | Python `3.13.7` (`requires-python >= 3.11`) |
| **Backend & Web Frameworks** | `fastapi==0.165.1`, `uvicorn==0.55.0`, `pydantic==2.14.4`, `jinja2==3.1.6` |
| **Database & ORM** | SQLite (WAL mode) with `sqlalchemy==2.1.9` |
| **Parsing, HTTP & PDF** | `defusedxml==0.7.1`, `httpx==0.29.0`, `xhtml2pdf==0.2.29` (plus optional `WeasyPrint` on Linux) |
| **Testing & Linting** | `pytest==8.4.2`, `ruff==0.17.6` |
| **External Auditing Tool** | Nmap (`7.94+`, optional on Windows when using XML upload; preinstalled on Kali Linux) |

*Table 6.1: Software and hardware environment specifications*

### 6.2 Implementation of Modules

#### 6.2.1 Scope Guard (`app/core/scope_guard.py`)
Validates every target token before scan creation or execution. Rejects empty inputs, `-` flag-like prefixes, unverified hostnames, public/multicast/unspecified IPs when `allow_private_only=True`, targets outside `allowed_cidrs`, and subnets exceeding `max_scan_hosts`.

#### 6.2.2 Defensive Scanner & Parser (`app/scanner/`)
- `profiles.py` strictly allowlists four non-destructive profiles: `discovery` (`-sn -T3`), `quick_lab` (`-sT -sV --top-ports 100`), `standard_service` (`-sT -sV --version-intensity 5 --top-ports 1000`), and `safe_nse_audit` (`--script banner,ssl-cert,http-title,ssh2-enum-algos`).
- `nmap_runner.py` invokes Nmap via `subprocess.run(..., shell=False)` with explicit timeout handling.
- `nmap_parser.py` uses `defusedxml.ElementTree.fromstring()` to neutralize XML External Entity (XXE) injection, selects the highest-accuracy `<osmatch>`, extracts CVE references from `<script>` tags, and normalizes CPEs via `app/core/cpe.py`.

#### 6.2.3 Multi-Source Threat Intelligence (`app/intel/`)
`NVDClient`, `KEVClient`, and `EPSSClient` communicate over `httpx` and are coordinated by `FeedManager`. Lookups check `CpeCveCache` in SQLite first within `feed_cache_ttl_hours`, falling back to remote APIs only when enabled, and supporting curated offline seeding (`app/intel/lab_seed.py`).

#### 6.2.4 Correlator, Scorer & Delta Engine (`app/correlation/`)
`correlate_scan()` merges duplicate `(host, port, protocol, cve_id)` hits from CPE lookup and NSE scripts, calculates composite scores (`0–100`), and hands results to `delta_engine.py` to update persistent `Finding` rows and compute `ScanDelta`.

#### 6.2.5 Orchestrator, Web GUI & PDF Exporter (`app/services/`, `app/api/`, `app/web/`)
- `pipeline.py` coordinates live background scans (`POST /api/v1/scans`) and immediate XML/JSON uploads (`POST /api/v1/scans/upload`).
- `app/web/templates/index.html`, `styles.css`, and `app.js` render the Nessus-style dark security operations dashboard featuring a 3-stage gradient prioritization funnel (`Raw Detections → Deduplicated CVEs → Critical/KEV`), tabbed SVG breakdown donut, inline open-port bar gauges, critical watchlist cards, and baseline delta modals.
- `report_generator.py` renders `report.html` via Jinja2 and exports PDF bytes using `WeasyPrint` with automatic pure-Python `xhtml2pdf` fallback.

### 6.3 Important Code Snippets

**Snippet 1: Defensive Target Scope Enforcement (`app/core/scope_guard.py`, lines 52–81)**
```python
    if cleaned.startswith("-"):
        raise ScopeViolationError(
            f"Target token '{cleaned}' rejected: flag-like prefixes are prohibited."
        )

    try:
        target_net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ScopeViolationError(
            f"Target '{cleaned}' must be a valid IPv4/IPv6 address or CIDR range: {exc}"
        ) from exc

    if target_net.is_multicast or target_net.is_unspecified:
        raise ScopeViolationError(f"Target '{cleaned}' uses a prohibited address range.")

    if allow_private_only and not (target_net.is_private or target_net.is_loopback):
        raise ScopeViolationError(
            f"Target '{cleaned}' is outside private/loopback space; external targets are blocked."
        )
```

**Snippet 2: Composite Risk Score Calculation (`app/correlation/risk_scorer.py`, lines 43–76)**
```python
    cvss = intel.cvss_v3_score if intel.cvss_v3_score is not None else 5.0
    cvss = max(0.0, min(10.0, cvss))
    cvss_component = (cvss / 10.0) * 55.0

    epss = intel.epss_score if intel.epss_score is not None else 0.0
    epss = max(0.0, min(1.0, epss))
    epss_component = epss * 20.0

    kev_component = 15.0 if intel.is_kev else 0.0
    exposure_component = 6.0 if port in HIGH_EXPOSURE_PORTS else 3.0
    confidence_component = max(0.0, min(1.0, match_confidence)) * 4.0

    raw_score = (
        cvss_component + epss_component + kev_component
        + exposure_component + confidence_component
    )
    total = round(min(100.0, max(0.0, raw_score)), 2)
```

### 6.4 Application Screenshots
`[Insert genuine screenshots captured from http://127.0.0.1:8000/ showing: (1) Overview Prioritization Funnel & Telemetry, (2) Scan Upload & History Delta Modal, and (3) Exported PDF Report]`

### 6.5 Chapter Summary
All six modules—scope guard, Nmap/XML ingestion, multi-source threat cache, deduplicating correlator, delta engine, and Web GUI/PDF reporter—were implemented cleanly with two runtime compatibility issues resolved during testing: (1) disabling FastAPI `0.165.1` native telemetry flags that conflicted with `opentelemetry-api==1.46.0` (`TypeError` in `get_logger`), and (2) serializing `ScanJobResponse` using `model_dump(mode="json")` before passing report payloads to `JSONResponse`.

---

## CHAPTER 7
## RESULTS AND DISCUSSION

### 7.1 Experimental Setup
NetTrace was evaluated on Windows running Python `3.13.7` inside an isolated virtual environment (`.venv`) using:
1. Automated `pytest` verification across all 9 test files (`29` test cases) using `httpx.MockTransport` for NVD/KEV/EPSS API payloads and mocked `subprocess` output for live Nmap execution.
2. End-to-end pipeline measurement using controlled VirtualBox lab XML fixtures (`lab_scan_v1.xml` baseline and `lab_scan_v2.xml` follow-up) paired with the 6-CVE offline seed pack.
3. A live `uvicorn` HTTP server smoke test (`run.py --no-browser --port 8765 --seed-demo`) probed over TCP loopback.

### 7.2 Quantitative Results

| Evaluation Metric | Baseline Scan (`lab_scan_v1.xml`) | Follow-Up Scan (`lab_scan_v2.xml`) | Notes / Verification |
| :--- | :--- | :--- | :--- |
| **End-to-End Ingestion & Correlation Time** | `427.80 ms` | `418.06 ms` | Measured with `time.perf_counter()` via FastAPI `TestClient` |
| **Hosts Up / Open Ports Observed** | `2` hosts / `6` ports | `2` hosts / `4` ports | `1` new port (`3306/tcp`), `3` closed ports (`21, 443, 8080`) |
| **Raw Detections → Deduplicated Findings** | `6` → `5` (`16.7%` reduction) | `3` → `3` (`0` duplicates) | `CVE-2014-0160` merged across CPE + NSE (`vulners`) |
| **Lifecycle Breakdown** | `5` `NEW` | `1` `NEW`, `2` `PERSISTENT`, `3` `REMEDIATED` | Exact match against closed vs. added ports |
| **PDF Report Size (`xhtml2pdf`)** | — | `12,926` bytes (`%PDF-`) | Exported via `/api/v1/reports/{scan_id}?format=pdf` |
| **Automated Test & Lint Suite** | `29 / 29` tests passed (`100%`) | `0` `ruff` lint errors | Verified after final code edit |

*Table 7.1: Pipeline evaluation metrics on controlled lab fixtures*

| CVE ID | Host : Port | Composite Risk Score | Risk Tier | Sources Merged | Lifecycle Status (Scan 2) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CVE-2011-2523` | `192.168.56.101:21` | `97.52` | `CRITICAL` | `cisa_kev`, `epss`, `nvd` | `REMEDIATED` |
| `CVE-2014-0160` | `192.168.56.101:443` | `85.49` | `CRITICAL` | `cisa_kev`, `epss`, `nmap_nse`, `nvd` | `REMEDIATED` |
| `CVE-2012-2122` | `192.168.56.101:3306` | `70.59` | `HIGH` | `epss`, `nvd` | `NEW` |
| `CVE-2022-42252` | `192.168.56.102:8080` | `63.41` | `HIGH` | `epss`, `nvd` | `REMEDIATED` |
| `CVE-2010-2075` | `192.168.56.101:80` | `60.09` | `HIGH` | `epss`, `nvd` | `PERSISTENT` |
| `CVE-2008-1657` | `192.168.56.101:22` | `48.39` | `MEDIUM` | `epss`, `nvd` | `PERSISTENT` |

*Table 7.2: Correlated findings, cross-source deduplication, and lifecycle transitions*

### 7.3 Graphical Results

```xychart-beta
    title "Composite Risk Score (0-100) by Correlated Lab CVE"
    x-axis ["CVE-2011-2523", "CVE-2014-0160", "CVE-2012-2122", "CVE-2022-42252", "CVE-2010-2075", "CVE-2008-1657"]
    y-axis "Composite Risk Score" 0 --> 100
    bar [97.52, 85.49, 70.59, 63.41, 60.09, 48.39]
```
*Figure 7.1: Composite risk scores across correlated VirtualBox lab findings*

### 7.4 Discussion
The measured results validate all core architectural goals:
1. **Cross-Source Deduplication**: In Scan 1, `CVE-2014-0160` (Heartbleed on `192.168.56.101:443`) appeared in both NVD CPE matching and the Nmap `<script id="vulners">` output. Rather than creating two alerts, `correlator.py` produced a single canonical finding tagged with all four sources (`cisa_kev`, `epss`, `nmap_nse`, `nvd`).
2. **Prioritization Improvement Over CVSS Alone**: `CVE-2014-0160` (CVSS `7.5`) scored `85.49` (`CRITICAL`)—higher than `CVE-2012-2122` (CVSS `8.1`, score `70.59`, `HIGH`)—because `CVE-2014-0160` is listed in CISA KEV (`+15` pts) and carries an EPSS score of `0.9718`, demonstrating more realistic risk ordering.
3. **Host Attack-Surface Reduction**: Following port hardening in Scan 2, host `192.168.56.102` dropped to `1` open port (`22/tcp`, no seeded CVEs) with an attack-surface score of `2.5 / 100`, while `192.168.56.101` scored `61.91 / 100`.
4. **Live Server Verification**: The `run.py` Uvicorn probe returned `200 OK` across `/api/v1/health`, `/dashboard`, `/static/app.js`, `/static/styles.css`, and `/api/v1/reports/latest?format=pdf` (`%PDF-`), plus `201 Created` on XML upload.

### 7.5 Limitations
- **Live Nmap Dependency**: On the Windows development machine, Nmap + Npcap was not installed locally, so live subprocess scanning was verified with mocked XML output while real Nmap binary execution awaits testing on the Kali Linux VirtualBox host (where `nmap` is preinstalled).
- **CPE Version Precision**: Keyword fallback matching (`product + version`) is broader than exact CPE 2.3 matching when Nmap banners omit patch levels, and deep version-range inequality parsing (`versionStartIncluding` / `versionEndExcluding` from NVD) is not yet evaluated beyond exact CPE criteria.
- **Single-User Local Console**: Designed as a single-tenant local lab console (like local Nessus) without multi-user RBAC or TLS termination.

### 7.6 Chapter Summary
Empirical testing confirmed sub-second offline correlation, exact baseline delta detection, effective KEV/EPSS risk differentiation, and clean PDF generation across 29 passing automated tests.

---

## CHAPTER 8
## CONCLUSION AND FUTURE SCOPE

### 8.1 Conclusion
**NetTrace** delivers a complete, modular, strictly defensive network attack-surface mapping and vulnerability correlation pipeline. Built on FastAPI, SQLAlchemy 2.0, SQLite, and Nmap/XML ingestion, the platform bridges raw reconnaissance data and actionable exposure management through strict lab scope enforcement, CPE 2.3 normalization, SQLite-cached multi-source correlation (**NVD**, **CISA KEV**, **FIRST EPSS**, **NSE**), deduplicated composite risk prioritization, historical remediation tracking, a Nessus-style local Web GUI, and automated HTML/JSON/PDF executive reports. All 6 implementation phases passed static linting (`ruff`) and automated verification (`29/29` `pytest` cases plus live Uvicorn HTTP probing).

### 8.2 Future Scope
1. **Live Kali Linux + VirtualBox Field Validation**: Execute live `safe_nse_audit` and `standard_service` scans directly from Kali Linux against isolated Metasploitable2/Ubuntu lab VMs.
2. **Fine-Grained NVD Version-Range Filtering**: Evaluate NVD `versionStartIncluding` and `versionEndExcluding` predicates locally to reduce false positives on backported Linux distro packages.
3. **Scheduled Recurring Lab Audits**: Add built-in cron-like scan scheduling for periodic baseline drift checks.
4. **PostgreSQL & Multi-User Authentication**: Enable optional PostgreSQL connection strings and role-based authentication for shared lab deployments.
5. **Interactive Network Topology Graph**: Visualize host-to-subnet relationships and lateral exposure paths directly inside the Web GUI.

---

## REFERENCES

[1] P. K. Manadhata and J. M. Wing, “An Attack Surface Metric,” *IEEE Transactions on Software Engineering*, vol. 37, no. 3, pp. 371–386, May–June 2011, doi: 10.1109/TSE.2010.60.

[2] P. Mell, K. Scarfone, and S. Romanosky, “Common Vulnerability Scoring System,” *IEEE Security & Privacy*, vol. 4, no. 6, pp. 85–89, Nov.–Dec. 2006, doi: 10.1109/MSP.2006.145.

[3] B. A. Cheikes, D. A. Waltermire, and K. Scarfone, *Common Platform Enumeration: Naming Specification Version 2.3*, NIST Interagency Report (NISTIR) 7695, National Institute of Standards and Technology, Aug. 2011.

[4] Y. Dong, W. Guo, Y. Chen, X. Xing, Y. Zhang, and G. Wang, “Towards the Detection of Inconsistencies in Public Security Vulnerability Reports,” in *Proc. 28th USENIX Security Symposium (USENIX Security 19)*, Santa Clara, CA, USA, 2019, pp. 869–885.

[5] J. Jacobs, S. Romanosky, B. Edwards, M. Roytman, and I. Adjerid, “Exploit Prediction Scoring System (EPSS),” *arXiv preprint arXiv:1908.04856*, Aug. 2019; see also J. Jacobs, S. Romanosky, O. Suciu, B. Edwards, and A. Sarabi, “Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights,” *arXiv preprint arXiv:2302.14172*, Feb. 2023.

[6] National Institute of Standards and Technology (NIST), “NVD CVE API v2.0 Documentation.” [Online]. Available: https://nvd.nist.gov/developers/vulnerabilities.

[7] Cybersecurity and Infrastructure Security Agency (CISA), “Known Exploited Vulnerabilities (KEV) Catalog.” [Online]. Available: https://www.cisa.gov/known-exploited-vulnerabilities-catalog.

[8] Forum of Incident Response and Security Teams (FIRST), “EPSS API Documentation.” [Online]. Available: https://www.first.org/epss/api.

[9] G. Lyon, *Nmap Network Scanning: The Official Nmap Project Guide to Network Discovery and Security Scanning*, Insecure.Com LLC, 2009. [Online]. Available: https://nmap.org/book/.

---

## APPENDIX

### Appendix A: Core API Endpoints Summary
- `GET /` and `GET /dashboard`: Dark SOC Web GUI dashboard (JSON metadata returned for API clients on `/`).
- `GET /api/v1/health`: Database status, resolved Nmap binary readiness, and active lab CIDR scope.
- `POST /api/v1/scans` and `POST /api/v1/scans/upload`: Launch live defensive scan or ingest Nmap XML/JSON artifact.
- `GET /api/v1/scans/{scan_id}/delta`: Retrieve host, port, and CVE diffs against baseline.
- `GET /api/v1/assets` and `GET /api/v1/assets/{asset_id}`: Persistent host inventory and port/CPE drill-down.
- `GET /api/v1/findings` and `GET /api/v1/dashboard/summary`: Deduplicated findings and aggregated overview telemetry.
- `POST /api/v1/feeds/seed-demo` and `POST /api/v1/feeds/sync-kev`: Offline seed pack and live CISA KEV sync.
- `GET /api/v1/reports/{scan_id}?format=html|pdf|json`: Executive report export.

### Appendix B: Verified Test Cases

| Test Case ID | Test Input / Action | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Submit public IP `8.8.8.8` or flag `-iL` to `scope_guard` | Rejected with `ScopeViolationError` / HTTP `403` | Rejected with HTTP `403` | **Pass** |
| **TC-02** | Parse XXE-malformed XML in `parse_nmap_xml()` | Blocked safely by `defusedxml` (`ParseError`) | Raised `ParseError` safely | **Pass** |
| **TC-03** | Parse `lab_scan_v1.xml` & normalize legacy CPE 2.2 tags | Converted to canonical 13-part CPE 2.3 strings | Verified for all 6 open services | **Pass** |
| **TC-04** | Lookup `vsftpd 2.3.4` twice via `FeedManager` | First hits mock NVD, second hits SQLite `CpeCveCache` | `nvd_calls == 1` across 2 lookups | **Pass** |
| **TC-05** | Correlate `CVE-2014-0160` present in both CPE & NSE `<script>` | Consolidated into 1 canonical finding with merged sources | 1 finding (`cisa_kev, epss, nmap_nse, nvd`) | **Pass** |
| **TC-06** | Upload `lab_scan_v2.xml` after `lab_scan_v1.xml` | Detect 1 new port, 3 closed ports, 3 remediated CVEs | Exact delta persisted & returned | **Pass** |
| **TC-07** | Export report via `GET /api/v1/reports/{id}?format=pdf` | HTTP `200`, `application/pdf`, `%PDF-` bytes | `200 OK`, `12,926` bytes (`%PDF-`) | **Pass** |
| **TC-08** | Run `python run.py --no-browser --port 8765 --seed-demo` | Server starts and serves Web GUI + REST endpoints | All endpoints returned `200`/`201` | **Pass** |

### Appendix C: Source Code / Repository Details
- **Repository URL (if applicable):** `[________________________________________]`
- **Instructions to run the project:**
  1. Create and activate a Python `3.11+` virtual environment (`python -m venv .venv`).
  2. Install dependencies: `pip install -r requirements.txt`.
  3. Launch NetTrace locally: `python run.py --seed-demo` and open `http://127.0.0.1:8000/`.
  4. Run tests and linting: `pytest` and `ruff check .`.
- **List of files/folders submitted:**
  - `run.py`, `requirements.txt`, `pyproject.toml`, `.env.example`, `.gitignore`, `README.md`, `PROJECT_STATE.md`
  - `app/` (`main.py`, `config.py`, `api/`, `core/`, `correlation/`, `db/`, `intel/`, `scanner/`, `schemas/`, `services/`, `web/`)
  - `docs/` (`MINOR_PROJECT_REPORT.md`)
  - `tests/` (9 test modules + `fixtures/lab_scan_v1.xml`, `fixtures/lab_scan_v2.xml`)
