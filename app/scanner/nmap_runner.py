"""Safe subprocess Nmap runner with strict argument and timeout controls."""

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from app.config import Settings, get_settings
from app.core.exceptions import ScannerError
from app.core.scope_guard import ValidatedScope
from app.scanner.profiles import build_nmap_command
from app.schemas.scan import ScanProfileName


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


def run_nmap_scan(
    scope: ValidatedScope,
    profile: ScanProfileName | str = ScanProfileName.STANDARD_SERVICE,
    settings: Settings | None = None,
) -> NmapExecutionResult:
    """Execute an allowlisted defensive Nmap scan and return XML bytes."""
    cfg = settings or get_settings()
    executable = resolve_nmap_executable(cfg.nmap_path)
    cmd = build_nmap_command(executable, profile, scope)

    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=False,
            shell=False,
            timeout=cfg.scan_timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerError(
            f"Nmap scan timed out after {cfg.scan_timeout_seconds} seconds."
        ) from exc
    except OSError as exc:
        raise ScannerError(f"Failed to invoke Nmap binary '{executable}': {exc}") from exc

    stderr_text = completed.stderr.decode("utf-8", errors="replace").strip()
    if completed.returncode != 0:
        detail = stderr_text or f"exit code {completed.returncode}"
        raise ScannerError(f"Nmap exited with non-zero status: {detail}")

    if not completed.stdout or not completed.stdout.strip():
        raise ScannerError("Nmap completed without producing XML output.")

    return NmapExecutionResult(
        command=cmd,
        xml_bytes=completed.stdout,
        stderr=stderr_text,
        return_code=completed.returncode,
    )
