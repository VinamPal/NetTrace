"""Unit tests for defensive Nmap scan profiles and subprocess runner."""

import subprocess
from pathlib import Path

import pytest

from app.config import Settings
from app.core.exceptions import ScannerError
from app.core.scope_guard import validate_target_spec
from app.scanner.nmap_runner import resolve_nmap_executable, run_nmap_scan
from app.scanner.profiles import build_nmap_command, get_profile_spec
from app.schemas.scan import ScanProfileName


def test_defensive_profiles_exclude_destructive_flags() -> None:
    scope = validate_target_spec("192.168.56.101", ["192.168.56.0/24"])
    for profile in ScanProfileName:
        spec = get_profile_spec(profile)
        cmd = build_nmap_command("nmap", spec.name, scope)
        joined = " ".join(cmd).lower()
        assert "-ox -" in joined
        assert "192.168.56.101" in cmd
        for forbidden in ("exploit", "brute", "dos", "intrusive", "-il"):
            assert forbidden not in joined


def test_rejects_unknown_profile() -> None:
    scope = validate_target_spec("192.168.56.101", ["192.168.56.0/24"])
    with pytest.raises(ScannerError, match="Unsupported scan profile"):
        build_nmap_command("nmap", "aggressive_exploit", scope)


def test_resolve_missing_nmap_raises_clear_error(monkeypatch) -> None:
    monkeypatch.setattr("app.scanner.nmap_runner.shutil.which", lambda _name: None)
    with pytest.raises(ScannerError, match="was not found on PATH"):
        resolve_nmap_executable("nmap")


def test_run_nmap_scan_success(monkeypatch) -> None:
    fixture = Path(__file__).parent / "fixtures" / "lab_scan_v1.xml"
    xml_bytes = fixture.read_bytes()

    monkeypatch.setattr(
        "app.scanner.nmap_runner.resolve_nmap_executable",
        lambda _p: "C:/nmap/nmap.exe",
    )

    def fake_run(cmd, **_kwargs):
        assert cmd[0] == "C:/nmap/nmap.exe"
        return subprocess.CompletedProcess(cmd, 0, stdout=xml_bytes, stderr=b"")

    monkeypatch.setattr("app.scanner.nmap_runner.subprocess.run", fake_run)

    scope = validate_target_spec("192.168.56.101", ["192.168.56.0/24"])
    result = run_nmap_scan(scope, ScanProfileName.QUICK_LAB, Settings())
    assert result.return_code == 0
    assert b"<nmaprun" in result.xml_bytes


def test_run_nmap_scan_timeout_and_nonzero_exit(monkeypatch) -> None:
    monkeypatch.setattr("app.scanner.nmap_runner.resolve_nmap_executable", lambda _p: "nmap")

    def fake_timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd=["nmap"], timeout=30)

    monkeypatch.setattr("app.scanner.nmap_runner.subprocess.run", fake_timeout)
    scope = validate_target_spec("192.168.56.101", ["192.168.56.0/24"])

    with pytest.raises(ScannerError, match="timed out"):
        run_nmap_scan(scope, ScanProfileName.DISCOVERY, Settings(scan_timeout_seconds=30))

    monkeypatch.setattr(
        "app.scanner.nmap_runner.subprocess.run",
        lambda cmd, **_kw: subprocess.CompletedProcess(
            cmd, 1, stdout=b"", stderr=b"Permission denied"
        ),
    )
    with pytest.raises(ScannerError, match="Permission denied"):
        run_nmap_scan(scope, ScanProfileName.DISCOVERY, Settings())
