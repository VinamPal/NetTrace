"""Unit tests for defensive Nmap scan profiles and streaming Popen runner."""

import io
import time
from pathlib import Path

import pytest

from app.config import Settings
from app.core.exceptions import ScannerError
from app.core.scope_guard import validate_target_spec
from app.scanner.nmap_runner import resolve_nmap_executable, run_nmap_scan
from app.scanner.profiles import build_nmap_command, get_profile_spec
from app.schemas.scan import ScanProfileName


class _FakePopen:
    """Minimal Popen double supporting stdout/stderr streaming, wait, and kill."""

    def __init__(
        self,
        stdout_bytes: bytes,
        stderr_bytes: bytes = b"",
        returncode: int = 0,
        delay_seconds: float = 0.0,
    ) -> None:
        self.stdout = io.BytesIO(stdout_bytes)
        self.stderr = io.BytesIO(stderr_bytes)
        self._returncode = returncode
        self._delay = delay_seconds
        self.killed = False

    def wait(self) -> int:
        if self._delay:
            time.sleep(self._delay)
        return self._returncode

    def kill(self) -> None:
        self.killed = True
        self._delay = 0.0


def test_defensive_profiles_exclude_destructive_flags() -> None:
    scope = validate_target_spec("192.168.56.101", ["192.168.56.0/24"])
    for profile in ScanProfileName:
        spec = get_profile_spec(profile)
        cmd = build_nmap_command("nmap", spec.name, scope)
        joined = " ".join(cmd).lower()
        assert "-ox -" in joined
        assert " -n " in f" {joined} "
        assert "--stats-every" in joined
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


def test_run_nmap_scan_streams_progress_and_xml(monkeypatch) -> None:
    fixture = Path(__file__).parent / "fixtures" / "lab_scan_v1.xml"
    xml_text = fixture.read_text(encoding="utf-8")
    stream_payload = xml_text.replace(
        "<host>",
        '<taskbegin task="Connect Scan" time="1733350001"/>\n'
        '<taskprogress task="Connect Scan" time="1733350003" percent="50.00" remaining="4"/>\n'
        '<taskprogress task="Service scan" time="1733350005" percent="80.00" remaining="2"/>\n'
        "<host>",
        1,
    ).encode("utf-8")

    monkeypatch.setattr(
        "app.scanner.nmap_runner.resolve_nmap_executable",
        lambda _p: "C:/nmap/nmap.exe",
    )

    def fake_popen(cmd, **_kwargs):
        assert cmd[0] == "C:/nmap/nmap.exe"
        return _FakePopen(stdout_bytes=stream_payload)

    monkeypatch.setattr("app.scanner.nmap_runner.subprocess.Popen", fake_popen)

    updates: list[tuple[int, str]] = []
    scope = validate_target_spec("192.168.56.101", ["192.168.56.0/24"])
    result = run_nmap_scan(
        scope,
        ScanProfileName.QUICK_LAB,
        Settings(),
        progress_callback=lambda pct, msg: updates.append((pct, msg)),
    )
    assert result.return_code == 0
    assert b"<nmaprun" in result.xml_bytes
    assert len(updates) == 3
    assert updates[0][0] < updates[1][0] < updates[2][0]
    assert "Connect Scan: 50%" in updates[1][1]


def test_run_nmap_scan_timeout_and_nonzero_exit(monkeypatch) -> None:
    monkeypatch.setattr("app.scanner.nmap_runner.resolve_nmap_executable", lambda _p: "nmap")

    fake_proc = _FakePopen(stdout_bytes=b"", delay_seconds=1.5)
    monkeypatch.setattr(
        "app.scanner.nmap_runner.subprocess.Popen",
        lambda *_a, **_kw: fake_proc,
    )
    scope = validate_target_spec("192.168.56.101", ["192.168.56.0/24"])

    # Override Timer delay cleanly via small custom timer simulation
    orig_timer = __import__("threading").Timer
    monkeypatch.setattr(
        "app.scanner.nmap_runner.threading.Timer",
        lambda _sec, fn: orig_timer(0.05, fn),
    )
    with pytest.raises(ScannerError, match="timed out"):
        run_nmap_scan(scope, ScanProfileName.DISCOVERY, Settings(scan_timeout_seconds=30))
    assert fake_proc.killed is True

    monkeypatch.setattr(
        "app.scanner.nmap_runner.subprocess.Popen",
        lambda *_a, **_kw: _FakePopen(
            stdout_bytes=b"", stderr_bytes=b"Permission denied", returncode=1
        ),
    )
    with pytest.raises(ScannerError, match="Permission denied"):
        run_nmap_scan(scope, ScanProfileName.DISCOVERY, Settings())
