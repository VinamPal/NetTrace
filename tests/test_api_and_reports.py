"""End-to-end integration tests for NetTrace REST API, Web GUI, and PDF/HTML reports."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import get_settings
from app.db import session as db_session
from app.main import create_app


def _make_isolated_client(tmp_path: Path, monkeypatch) -> TestClient:
    db_file = tmp_path / "e2e_nettrace.db"
    monkeypatch.setenv("NETTRACE_DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NETTRACE_DATA_DIR", str(tmp_path))

    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None
    app = create_app()
    return TestClient(app)


def test_end_to_end_upload_correlation_delta_dashboard_and_pdf(
    tmp_path: Path, monkeypatch
) -> None:
    fixtures_dir = Path(__file__).parent / "fixtures"
    xml_v1 = (fixtures_dir / "lab_scan_v1.xml").read_bytes()
    xml_v2 = (fixtures_dir / "lab_scan_v2.xml").read_bytes()

    with _make_isolated_client(tmp_path, monkeypatch) as client:
        # 1. Seed offline lab intelligence
        seed_resp = client.post("/api/v1/feeds/seed-demo")
        assert seed_resp.status_code == 200
        assert seed_resp.json()["cves_seeded"] >= 5

        feed_status = client.get("/api/v1/feeds/status")
        assert feed_status.status_code == 200
        assert feed_status.json()["cached_cves"] >= 5

        # 2. Upload Baseline Scan v1
        r1 = client.post(
            "/api/v1/scans/upload",
            data={"name": "Lab Baseline", "allow_remote_intel": "false"},
            files={"file": ("lab_scan_v1.xml", xml_v1, "application/xml")},
        )
        assert r1.status_code == 201
        scan1 = r1.json()
        assert scan1["status"] == "completed"
        assert scan1["summary_json"]["hosts_up"] == 2
        assert scan1["summary_json"]["open_ports"] == 6
        assert scan1["summary_json"]["deduplicated_findings"] == 5

        # 3. Upload Follow-up Scan v2 (auto-links baseline to Scan 1)
        r2 = client.post(
            "/api/v1/scans/upload",
            data={"name": "Lab Follow-up", "allow_remote_intel": "false"},
            files={"file": ("lab_scan_v2.xml", xml_v2, "application/xml")},
        )
        assert r2.status_code == 201
        scan2 = r2.json()
        assert scan2["baseline_scan_id"] == scan1["id"]
        assert scan2["summary_json"]["new_ports"] == 1
        assert scan2["summary_json"]["closed_ports"] == 3
        assert scan2["summary_json"]["remediated_findings"] == 3

        # 4. Verify Scan Delta endpoint
        delta_resp = client.get(f"/api/v1/scans/{scan2['id']}/delta")
        assert delta_resp.status_code == 200
        delta = delta_resp.json()
        assert len(delta["new_ports"]) == 1
        assert len(delta["closed_ports"]) == 3
        assert len(delta["remediated_findings"]) == 3

        # 5. Verify Assets & Asset detail endpoints
        assets_resp = client.get("/api/v1/assets")
        assert assets_resp.status_code == 200
        assets = assets_resp.json()
        assert len(assets) == 2
        detail_resp = client.get(f"/api/v1/assets/{assets[0]['id']}")
        assert detail_resp.status_code == 200
        assert "services" in detail_resp.json()

        # 6. Verify Findings filtering (KEV & Remediated)
        kev_resp = client.get("/api/v1/findings?kev_only=true")
        assert kev_resp.status_code == 200
        assert len(kev_resp.json()) == 2

        rem_resp = client.get("/api/v1/findings?lifecycle_status=REMEDIATED")
        assert rem_resp.status_code == 200
        assert len(rem_resp.json()) == 3

        # 7. Verify Dashboard Summary telemetry
        dash_resp = client.get("/api/v1/dashboard/summary")
        assert dash_resp.status_code == 200
        dash = dash_resp.json()
        assert dash["kpis"]["hosts_up"] == 2
        assert dash["kpis"]["remediated_findings"] == 3
        assert dash["funnel"]["raw_detections"] >= dash["funnel"]["deduplicated_findings"]
        assert len(dash["headline_cves"]) >= 1

        # 8. Verify HTML, JSON, and PDF Reports (default excludes historical delta)
        html_rep = client.get(f"/api/v1/reports/{scan2['id']}?format=html")
        assert html_rep.status_code == 200
        assert "NetTrace Executive Vulnerability Assessment Report" in html_rep.text
        assert "Historical Baseline Delta" not in html_rep.text
        assert "Oracle VirtualBox" in html_rep.text
        assert "Virtual Machine" in html_rep.text
        assert "CVE-2011-2523" not in html_rep.text  # remediated in prior scan

        html_hist = client.get(f"/api/v1/reports/{scan2['id']}?format=html&include_history=true")
        assert html_hist.status_code == 200
        assert "Historical Baseline Delta" in html_hist.text
        assert "CVE-2011-2523" in html_hist.text

        json_rep = client.get("/api/v1/reports/latest?format=json")
        assert json_rep.status_code == 200
        assert json_rep.json()["scan"]["id"] == scan2["id"]
        assert json_rep.json()["include_history"] is False
        assert json_rep.json()["delta"] is None

        pdf_rep = client.get(f"/api/v1/reports/{scan2['id']}?format=pdf")
        assert pdf_rep.status_code == 200
        assert pdf_rep.headers["content-type"] == "application/pdf"
        assert pdf_rep.content.startswith(b"%PDF-")

        # 9. Verify arbitrary IP/subnet target is accepted while flag injection is blocked
        monkeypatch.setattr("app.api.scans.execute_live_scan_job", lambda *_a, **_kw: None)
        any_ip_resp = client.post(
            "/api/v1/scans",
            json={
                "name": "Arbitrary Subnet Scan",
                "target_spec": "10.71.193.0/24",
                "profile": "quick_lab",
            },
        )
        assert any_ip_resp.status_code == 202

        blocked_resp = client.post(
            "/api/v1/scans",
            json={
                "name": "Flag Injection",
                "target_spec": "-iL /etc/passwd",
                "profile": "quick_lab",
            },
        )
        assert blocked_resp.status_code == 403

        # 10. Verify Web GUI routes
        ui_resp = client.get("/dashboard")
        assert ui_resp.status_code == 200
        assert "NETTRACE" in ui_resp.text
        assert "/static/app.js" in ui_resp.text

        browser_root = client.get("/", headers={"Accept": "text/html"})
        assert browser_root.status_code == 200
        assert "Attack-Surface" in browser_root.text

        # 11. Verify Delete endpoints for findings, scans/reports, and assets
        all_findings = client.get("/api/v1/findings").json()
        assert len(all_findings) >= 1
        del_finding = client.delete(f"/api/v1/findings/{all_findings[0]['id']}")
        assert del_finding.status_code == 204

        # Delete scan1 (baseline) -> scan2, scan3, and surviving assets stay intact
        del_scan1 = client.delete(f"/api/v1/scans/{scan1['id']}")
        assert del_scan1.status_code == 204
        remaining_scans = client.get("/api/v1/scans").json()
        assert len(remaining_scans) == 2
        assert scan1["id"] not in {s["id"] for s in remaining_scans}
        assert len(client.get("/api/v1/assets").json()) == 2

        # Delete an individual asset
        remaining_assets = client.get("/api/v1/assets").json()
        del_asset = client.delete(f"/api/v1/assets/{remaining_assets[0]['id']}")
        assert del_asset.status_code == 204
        assert len(client.get("/api/v1/assets").json()) == 1

        # Clear remaining scan data while keeping cached CVE threat intel
        clear_resp = client.delete("/api/v1/scans")
        assert clear_resp.status_code == 200
        assert client.get("/api/v1/scans").json() == []
        assert client.get("/api/v1/assets").json() == []
        assert client.get("/api/v1/findings").json() == []
        assert client.get("/api/v1/feeds/status").json()["cached_cves"] >= 5

    if db_session._engine is not None:
        db_session._engine.dispose()
    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None


def test_archive_unarchive_and_interactive_dashboard_scan_filter(
    tmp_path: Path, monkeypatch
) -> None:
    fixtures_dir = Path(__file__).parent / "fixtures"
    xml_v1 = (fixtures_dir / "lab_scan_v1.xml").read_bytes()
    xml_v2 = (fixtures_dir / "lab_scan_v2.xml").read_bytes()

    with _make_isolated_client(tmp_path, monkeypatch) as client:
        assert client.post("/api/v1/feeds/seed-demo").status_code == 200

        s1 = client.post(
            "/api/v1/scans/upload",
            data={"name": "Baseline V1", "allow_remote_intel": "false"},
            files={"file": ("lab_scan_v1.xml", xml_v1, "application/xml")},
        ).json()
        s2 = client.post(
            "/api/v1/scans/upload",
            data={"name": "Followup V2", "allow_remote_intel": "false"},
            files={"file": ("lab_scan_v2.xml", xml_v2, "application/xml")},
        ).json()

        # Overview scan selector returns stats scoped to the requested scan_id
        sum_s1 = client.get(f"/api/v1/dashboard/summary?scan_id={s1['id']}")
        assert sum_s1.status_code == 200
        assert sum_s1.json()["latest_scan"]["id"] == s1["id"]
        assert sum_s1.json()["kpis"]["open_ports"] == 6

        # Archive s2 -> default list hides s2 and overview falls back to active s1
        arch_s2 = client.post(f"/api/v1/scans/{s2['id']}/archive")
        assert arch_s2.status_code == 200
        assert arch_s2.json()["is_archived"] is True

        active_scans = client.get("/api/v1/scans").json()
        assert [s["id"] for s in active_scans] == [s1["id"]]

        all_scans = client.get("/api/v1/scans?include_archived=true").json()
        assert len(all_scans) == 2

        summary_after_arch = client.get("/api/v1/dashboard/summary").json()
        assert summary_after_arch["latest_scan"]["id"] == s1["id"]

        # Unarchive s2 restores it to default list
        unarch_s2 = client.post(f"/api/v1/scans/{s2['id']}/unarchive")
        assert unarch_s2.status_code == 200
        assert unarch_s2.json()["is_archived"] is False
        assert len(client.get("/api/v1/scans").json()) == 2

        # Archive & unarchive asset
        assets = client.get("/api/v1/assets").json()
        target_asset = assets[0]
        assert client.post(f"/api/v1/assets/{target_asset['id']}/archive").status_code == 200
        assert len(client.get("/api/v1/assets").json()) == len(assets) - 1
        assert len(client.get("/api/v1/assets?include_archived=true").json()) == len(assets)
        assert client.post(f"/api/v1/assets/{target_asset['id']}/unarchive").status_code == 200
        assert len(client.get("/api/v1/assets").json()) == len(assets)

        # Archive & unarchive finding
        findings = client.get("/api/v1/findings").json()
        target_finding = findings[0]
        assert client.post(f"/api/v1/findings/{target_finding['id']}/archive").status_code == 200
        assert len(client.get("/api/v1/findings").json()) == len(findings) - 1
        assert (
            len(client.get("/api/v1/findings?include_archived=true").json())
            == len(findings)
        )
        assert (
            client.post(f"/api/v1/findings/{target_finding['id']}/unarchive").status_code
            == 200
        )

        # Dashboard HTML contains interactive overview, Show Archived controls, and copyright notice
        ui_html = client.get("/dashboard").text
        assert "overview-scan-select" in ui_html
        assert "history-show-archived" in ui_html
        assert "assets-show-archived" in ui_html
        assert "findings-show-archived" in ui_html
        assert "reports-show-archived" in ui_html
        assert "finding-tier-chip" in ui_html
        assert "Vinam Pal" in ui_html
        assert "All Rights Reserved" in ui_html

        rep_html = client.get(f"/api/v1/reports/{s1['id']}?format=html").text
        assert "Vinam Pal" in rep_html
        assert "All Rights Reserved" in rep_html

    if db_session._engine is not None:
        db_session._engine.dispose()
    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None


def test_stale_scan_recovery_and_progress_fields(tmp_path: Path, monkeypatch) -> None:
    from app.db.models import ScanJob

    db_file = tmp_path / "recovery.db"
    monkeypatch.setenv("NETTRACE_DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("NETTRACE_DATA_DIR", str(tmp_path))

    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None

    engine = db_session.create_db_engine(f"sqlite:///{db_file.as_posix()}")
    db_session.init_db(engine)
    with db_session.sessionmaker(bind=engine)() as db:
        db.add(
            ScanJob(
                name="Interrupted Scan",
                target_spec="192.168.56.101",
                status="running",
                progress_percent=42,
                status_message="Nmap Connect Scan: 45%",
            )
        )
        db.commit()
    engine.dispose()

    # Boot app -> lifespan should mark the stale running scan as failed cleanly
    app = create_app()
    with TestClient(app) as client:
        scans = client.get("/api/v1/scans").json()
        assert len(scans) == 1
        assert scans[0]["status"] == "failed"
        assert scans[0]["progress_percent"] == 42
        assert "Interrupted by server restart" in scans[0]["status_message"]

    if db_session._engine is not None:
        db_session._engine.dispose()
    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None


def test_stop_active_scan_endpoint_and_ui_control(tmp_path: Path, monkeypatch) -> None:
    import threading

    from app.core.exceptions import ScanCancelledError
    from app.services import pipeline as pipeline_mod

    started = threading.Event()
    released = threading.Event()

    def _fake_slow_stage(
        target_tokens,
        profile="standard_service",
        stage="discovery",
        ports=None,
        settings=None,
        progress_callback=None,
        cancel_event=None,
        on_process_start=None,
        pct_mapper=None,
    ):
        class _DummyProc:
            def terminate(self) -> None:
                released.set()

            def kill(self) -> None:
                released.set()

            def poll(self):
                return 0 if released.is_set() else None

        if on_process_start is not None:
            on_process_start(_DummyProc())
        if progress_callback is not None:
            pct = pct_mapper("Ping Scan", 50.0) if pct_mapper else 18
            progress_callback(pct, "Nmap Ping Scan: 50%")
        started.set()
        released.wait(timeout=3.0)
        if cancel_event is not None and cancel_event.is_set():
            raise ScanCancelledError("Nmap scan was stopped by user.")
        raise AssertionError("Expected scan cancellation to stop slow scan")

    monkeypatch.setattr(pipeline_mod, "run_nmap_stage", _fake_slow_stage)

    with _make_isolated_client(tmp_path, monkeypatch) as client:
        # Avoid spawning TestClient's BackgroundTask before we inspect running state:
        # run the background job in our own thread against the same SQLite DB.
        from app.db.models import ScanJob

        with db_session.get_session_factory()() as db:
            job = ScanJob(
                name="Long Subnet Sweep",
                target_spec="192.168.56.101",
                profile="discovery",
                status="pending",
            )
            db.add(job)
            db.commit()
            db.refresh(job)
            scan_id = job.id

        worker = threading.Thread(
            target=pipeline_mod.execute_live_scan_job,
            args=(scan_id, get_settings(), False, db_session.get_session_factory()),
        )
        worker.start()
        assert started.wait(timeout=3.0)

        # Stopping the active scan sets status="stopped" and terminates the runner cleanly
        stop_resp = client.post(f"/api/v1/scans/{scan_id}/stop")
        assert stop_resp.status_code == 200
        assert stop_resp.json()["status"] == "stopped"
        assert "Stopped by user" in stop_resp.json()["status_message"]

        worker.join(timeout=3.0)
        assert not worker.is_alive()

        fetched = client.get(f"/api/v1/scans/{scan_id}").json()["scan"]
        assert fetched["status"] == "stopped"
        assert fetched["progress_percent"] >= 10

        # Stopped scan can now be deleted cleanly
        assert client.delete(f"/api/v1/scans/{scan_id}").status_code == 204

        # Completed scan returns 409 Conflict if stop is requested
        fixtures_dir = Path(__file__).parent / "fixtures"
        xml_v1 = (fixtures_dir / "lab_scan_v1.xml").read_bytes()
        done_scan = client.post(
            "/api/v1/scans/upload",
            data={"name": "Finished Scan", "allow_remote_intel": "false"},
            files={"file": ("lab_scan_v1.xml", xml_v1, "application/xml")},
        ).json()
        assert client.post(f"/api/v1/scans/{done_scan['id']}/stop").status_code == 409

        # Dashboard HTML exposes global Stop Scan button & cache-busted static assets
        ui_html = client.get("/dashboard").text
        assert "stop-active-scan-btn" in ui_html
        assert "/static/app.js?v=" in ui_html
        assert "/static/styles.css?v=" in ui_html
        assert "resumeScan" in client.get("/static/app.js").text

    if db_session._engine is not None:
        db_session._engine.dispose()
    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None


def test_staged_chaining_stop_and_resume_workflow(tmp_path: Path, monkeypatch) -> None:
    import threading

    from app.core.exceptions import ScanCancelledError
    from app.scanner.nmap_runner import NmapExecutionResult
    from app.services import pipeline as pipeline_mod

    monkeypatch.setattr(pipeline_mod, "STAGE_HOST_BATCH_SIZE", 1)

    stage_calls: list[tuple[str, list[str], str | None]] = []
    pause_on_batch2 = True
    batch2_started = threading.Event()
    batch2_released = threading.Event()

    def _xml_wrap(body: str) -> bytes:
        return (
            '<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94">'
            f"{body}"
            '<runstats><finished elapsed="1.5"/></runstats></nmaprun>'
        ).encode()

    def _fake_stage_runner(
        target_tokens,
        profile="quick_lab",
        stage="discovery",
        ports=None,
        settings=None,
        progress_callback=None,
        cancel_event=None,
        on_process_start=None,
        pct_mapper=None,
    ):
        stage_calls.append((stage, list(target_tokens), ports))
        if stage == "discovery":
            xml_bytes = _xml_wrap(
                '<host><status state="up"/><address addr="192.168.56.101" addrtype="ipv4"/>'
                "</host>"
                '<host><status state="up"/><address addr="192.168.56.102" addrtype="ipv4"/>'
                "</host>"
            )
            return NmapExecutionResult(
                command=["nmap"], xml_bytes=xml_bytes, stderr="", return_code=0
            )

        if stage == "port_scan":
            ip = target_tokens[0]
            if ip == "192.168.56.102" and pause_on_batch2:
                class _Batch2Proc:
                    def terminate(self) -> None:
                        batch2_released.set()

                    def kill(self) -> None:
                        batch2_released.set()

                    def poll(self):
                        return 0 if batch2_released.is_set() else None

                if on_process_start is not None:
                    on_process_start(_Batch2Proc())
                batch2_started.set()
                batch2_released.wait(timeout=3.0)
                if cancel_event is not None and cancel_event.is_set():
                    raise ScanCancelledError("Scan stopped by user.")

            if ip == "192.168.56.101":
                xml_bytes = _xml_wrap(
                    '<host><status state="up"/><address addr="192.168.56.101" addrtype="ipv4"/>'
                    "<ports>"
                    '<port protocol="tcp" portid="21"><state state="open"/>'
                    '<service name="ftp"/></port>'
                    '<port protocol="tcp" portid="22"><state state="open"/>'
                    '<service name="ssh"/></port>'
                    "</ports></host>"
                )
            else:
                xml_bytes = _xml_wrap(
                    '<host><status state="up"/><address addr="192.168.56.102" addrtype="ipv4"/>'
                    "<ports>"
                    '<port protocol="tcp" portid="80"><state state="open"/>'
                    '<service name="http"/></port>'
                    "</ports></host>"
                )
            return NmapExecutionResult(
                command=["nmap"], xml_bytes=xml_bytes, stderr="", return_code=0
            )

        if stage == "service_nse":
            ip = target_tokens[0]
            if ip == "192.168.56.101":
                xml_bytes = _xml_wrap(
                    '<host><status state="up"/><address addr="192.168.56.101" addrtype="ipv4"/>'
                    "<ports>"
                    '<port protocol="tcp" portid="21"><state state="open"/>'
                    '<service name="ftp" product="vsftpd" version="2.3.4">'
                    "<cpe>cpe:/a:vsftpd:vsftpd:2.3.4</cpe></service></port>"
                    '<port protocol="tcp" portid="22"><state state="open"/>'
                    '<service name="ssh" product="OpenSSH" version="4.7p1">'
                    "<cpe>cpe:/a:openbsd:openssh:4.7p1</cpe></service></port>"
                    "</ports></host>"
                )
            else:
                xml_bytes = _xml_wrap(
                    '<host><status state="up"/><address addr="192.168.56.102" addrtype="ipv4"/>'
                    "<ports>"
                    '<port protocol="tcp" portid="80"><state state="open"/>'
                    '<service name="http" product="Apache httpd" version="2.2.8">'
                    "<cpe>cpe:/a:apache:http_server:2.2.8</cpe></service></port>"
                    "</ports></host>"
                )
            return NmapExecutionResult(
                command=["nmap"], xml_bytes=xml_bytes, stderr="", return_code=0
            )

        raise AssertionError(f"Unexpected stage {stage}")

    monkeypatch.setattr(pipeline_mod, "run_nmap_stage", _fake_stage_runner)

    with _make_isolated_client(tmp_path, monkeypatch) as client:
        assert client.post("/api/v1/feeds/seed-demo").status_code == 200

        from app.db.models import ScanJob

        with db_session.get_session_factory()() as db:
            job = ScanJob(
                name="Resumable Lab Sweep",
                target_spec="192.168.56.101, 192.168.56.102",
                profile="quick_lab",
                status="pending",
                checkpoint_json={"stage": "discovery", "allow_remote_intel": False},
            )
            db.add(job)
            db.commit()
            db.refresh(job)
            scan_id = job.id

        worker = threading.Thread(
            target=pipeline_mod.execute_live_scan_job,
            args=(scan_id, get_settings(), False, db_session.get_session_factory()),
        )
        worker.start()
        assert batch2_started.wait(timeout=3.0)

        # Stop while Stage 2 Batch 2 is running -> Batch 1 checkpoint is preserved.
        assert client.post(f"/api/v1/scans/{scan_id}/stop").status_code == 200
        worker.join(timeout=3.0)
        assert not worker.is_alive()

        with db_session.get_session_factory()() as db:
            stopped_job = db.get(ScanJob, scan_id)
            assert stopped_job is not None
            assert stopped_job.status == "stopped"
            cp = stopped_job.checkpoint_json or {}
            assert cp["stage"] == "port_scan"
            assert cp["port_scanned_hosts"] == ["192.168.56.101"]

        # Resume scan from checkpoint: must skip Stage 1 and Batch 1 (192.168.56.101).
        stage_calls.clear()
        pause_on_batch2 = False
        resume_resp = client.post(f"/api/v1/scans/{scan_id}/resume")
        assert resume_resp.status_code == 202

        completed = client.get(f"/api/v1/scans/{scan_id}").json()["scan"]
        assert completed["status"] == "completed"
        assert completed["summary_json"]["hosts_up"] == 2
        assert completed["summary_json"]["open_ports"] == 3
        assert completed["summary_json"]["deduplicated_findings"] >= 1

        assert stage_calls == [
            ("port_scan", ["192.168.56.102"], None),
            ("service_nse", ["192.168.56.101"], "21,22"),
            ("service_nse", ["192.168.56.102"], "80"),
        ]

    if db_session._engine is not None:
        db_session._engine.dispose()
    get_settings.cache_clear()
    db_session._engine = None
    db_session._session_factory = None
