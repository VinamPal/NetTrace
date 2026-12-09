"""Safe streaming subprocess Nmap runner with live progress and stop support."""

import os
import re
import shutil
import signal
import subprocess
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.config import Settings, get_settings
from app.core.exceptions import ScanCancelledError, ScannerError
from app.core.scope_guard import ValidatedScope
from app.scanner.profiles import build_nmap_command, build_stage_command
from app.schemas.scan import ScanProfileName

ProgressCallback = Callable[[int, str], None]
ProcessStartCallback = Callable[[Any], None]
PercentMapper = Callable[[str, float], int]

_TASK_BEGIN_RE = re.compile(r'<taskbegin\b[^>]*\btask="([^"]+)"')
_TASK_PROGRESS_RE = re.compile(
    r'<taskprogress\b[^>]*\btask="([^"]+)"[^>]*\bpercent="([0-9.]+)"'
    r'(?:[^>]*\bremaining="([0-9]+)")?'
)


@dataclass(frozen=True)
class NmapExecutionResult:
    """Raw XML output and execution metadata from a defensive Nmap run."""

    command: list[str]
    xml_bytes: bytes
    stderr: str
    return_code: int


def resolve_nmap_executable(configured_path: str) -> str:
    """Locate the configured Nmap binary or raise ScannerError."""
    path_candidate = Path(configured_path)
    if path_candidate.is_file():
        return str(path_candidate)

    resolved = shutil.which(configured_path)
    if resolved:
        return resolved

    raise ScannerError(
        f"Nmap executable '{configured_path}' was not found on PATH. "
        "Install Nmap (and Npcap on Windows) or upload an Nmap XML file instead."
    )


def _map_nmap_task_percent(task_name: str, task_pct: float) -> int:
    """Map multi-phase Nmap task progress into monotonic 10-85% pipeline range."""
    clamped = max(0.0, min(100.0, task_pct))
    lowered = task_name.lower()
    if "ping" in lowered or "arp" in lowered:
        return int(round(10 + (clamped / 100.0) * 12))
    if "connect" in lowered or "stealth" in lowered or "syn" in lowered:
        return int(round(22 + (clamped / 100.0) * 43))
    if "service" in lowered or "nse" in lowered or "os" in lowered:
        return int(round(65 + (clamped / 100.0) * 20))
    return int(round(15 + (clamped / 100.0) * 70))


def _kill_process_tree(proc: Any, sig_kill: bool = False) -> None:
    if proc is None:
        return
    pid = getattr(proc, "pid", None)
    if os.name == "posix" and isinstance(pid, int) and hasattr(os, "killpg"):
        sig = signal.SIGKILL if sig_kill else signal.SIGTERM
        try:
            os.killpg(pid, sig)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass

    try:
        if sig_kill or not hasattr(proc, "terminate"):
            proc.kill()
        else:
            proc.terminate()
    except OSError:
        pass


def terminate_nmap_process(proc: Any) -> None:
    """Terminate an active Nmap subprocess cleanly, with rapid kill fallback."""
    if proc is None:
        return
    _kill_process_tree(proc, sig_kill=False)

    if hasattr(proc, "poll") and proc.poll() is None:
        def _force_kill_if_running() -> None:
            try:
                if proc.poll() is None:
                    _kill_process_tree(proc, sig_kill=True)
            except OSError:
                pass

        fallback = threading.Timer(0.35, _force_kill_if_running)
        fallback.daemon = True
        fallback.start()


def _execute_nmap_command(
    cmd: list[str],
    executable: str,
    cfg: Settings,
    progress_callback: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
    on_process_start: ProcessStartCallback | None = None,
    pct_mapper: PercentMapper | None = None,
) -> NmapExecutionResult:
    """Execute a pre-validated Nmap command vector and stream XML/progress."""
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Nmap scan was stopped by user.")

    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "shell": False,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except OSError as exc:
        raise ScannerError(f"Failed to invoke Nmap binary '{executable}': {exc}") from exc

    if on_process_start is not None:
        on_process_start(proc)

    if cancel_event is not None and cancel_event.is_set():
        terminate_nmap_process(proc)
        proc.wait()
        raise ScanCancelledError("Nmap scan was stopped by user.")

    timed_out = threading.Event()
    timeout_seconds = (
        cfg.scan_timeout_seconds
        if cfg.scan_timeout_seconds is not None and cfg.scan_timeout_seconds > 0
        else None
    )
    timer: threading.Timer | None = None
    if timeout_seconds is not None:
        def _on_timeout() -> None:
            timed_out.set()
            _kill_process_tree(proc, sig_kill=True)

        timer = threading.Timer(timeout_seconds, _on_timeout)
        timer.daemon = True
        timer.start()

    stderr_chunks: list[bytes] = []

    def _drain_stderr() -> None:
        if proc.stderr is None:
            return
        for chunk in iter(lambda: proc.stderr.read(4096), b""):
            stderr_chunks.append(chunk)

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()

    stdout_chunks: list[bytes] = []
    mapper = pct_mapper or _map_nmap_task_percent
    last_pct = 0

    try:
        if proc.stdout is not None:
            for raw_line in proc.stdout:
                if cancel_event is not None and cancel_event.is_set():
                    terminate_nmap_process(proc)
                    break

                stdout_chunks.append(raw_line)
                if progress_callback is None:
                    continue

                line_str = raw_line.decode("utf-8", errors="replace")
                prog_match = _TASK_PROGRESS_RE.search(line_str)
                if prog_match:
                    task_name = prog_match.group(1)
                    task_pct = float(prog_match.group(2))
                    remaining = prog_match.group(3)
                    mapped = max(last_pct, mapper(task_name, task_pct))
                    last_pct = mapped
                    eta_part = f", ~{remaining}s left" if remaining else ""
                    progress_callback(
                        mapped,
                        f"Nmap {task_name}: {task_pct:.0f}%{eta_part}",
                    )
                    continue

                begin_match = _TASK_BEGIN_RE.search(line_str)
                if begin_match:
                    task_name = begin_match.group(1)
                    mapped = max(last_pct, mapper(task_name, 0.0))
                    last_pct = mapped
                    progress_callback(mapped, f"Nmap starting: {task_name}")

        return_code = proc.wait()
        stderr_thread.join(timeout=2.0)
    finally:
        if timer is not None:
            timer.cancel()

    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Nmap scan was stopped by user.")

    if timed_out.is_set():
        raise ScannerError(f"Nmap scan timed out after {timeout_seconds} seconds.")

    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
    if return_code != 0:
        detail = stderr_text or f"exit code {return_code}"
        raise ScannerError(f"Nmap exited with non-zero status: {detail}")

    xml_bytes = b"".join(stdout_chunks)
    if not xml_bytes.strip():
        raise ScannerError("Nmap completed without producing XML output.")

    return NmapExecutionResult(
        command=cmd,
        xml_bytes=xml_bytes,
        stderr=stderr_text,
        return_code=return_code,
    )


def run_nmap_scan(
    scope: ValidatedScope,
    profile: ScanProfileName | str = ScanProfileName.STANDARD_SERVICE,
    settings: Settings | None = None,
    progress_callback: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
    on_process_start: ProcessStartCallback | None = None,
) -> NmapExecutionResult:
    """Execute an allowlisted defensive Nmap scan and stream progress updates."""
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Nmap scan was stopped by user.")

    cfg = settings or get_settings()
    executable = resolve_nmap_executable(cfg.nmap_path)
    cmd = build_nmap_command(executable, profile, scope)
    return _execute_nmap_command(
        cmd=cmd,
        executable=executable,
        cfg=cfg,
        progress_callback=progress_callback,
        cancel_event=cancel_event,
        on_process_start=on_process_start,
    )


def run_nmap_stage(
    target_tokens: list[str],
    profile: ScanProfileName | str,
    stage: str,
    ports: str | None = None,
    settings: Settings | None = None,
    progress_callback: ProgressCallback | None = None,
    cancel_event: threading.Event | None = None,
    on_process_start: ProcessStartCallback | None = None,
    pct_mapper: PercentMapper | None = None,
) -> NmapExecutionResult:
    """Execute one persisted stage (discovery, port_scan, or service_nse)."""
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelledError("Nmap scan was stopped by user.")

    cfg = settings or get_settings()
    executable = resolve_nmap_executable(cfg.nmap_path)
    cmd = build_stage_command(
        nmap_executable=executable,
        profile=profile,
        target_tokens=target_tokens,
        stage=stage,
        ports=ports,
    )
    return _execute_nmap_command(
        cmd=cmd,
        executable=executable,
        cfg=cfg,
        progress_callback=progress_callback,
        cancel_event=cancel_event,
        on_process_start=on_process_start,
        pct_mapper=pct_mapper,
    )
