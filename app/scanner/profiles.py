"""Allowlisted, strictly defensive Nmap scan profiles."""

from dataclasses import dataclass

from app.core.exceptions import ScannerError
from app.core.scope_guard import ValidatedScope
from app.schemas.scan import ScanProfileName


@dataclass(frozen=True)
class ScanProfileSpec:
    """Definition of an allowlisted non-destructive Nmap scan profile."""

    name: ScanProfileName
    description: str
    flags: tuple[str, ...]


DEFENSIVE_PROFILES: dict[ScanProfileName, ScanProfileSpec] = {
    ScanProfileName.DISCOVERY: ScanProfileSpec(
        name=ScanProfileName.DISCOVERY,
        description="Fast host discovery only (no port scan, DNS disabled).",
        flags=(
            "-sn",
            "-T4",
            "-n",
            "--max-retries",
            "2",
            "--host-timeout",
            "30s",
            "--stats-every",
            "2s",
            "--reason",
        ),
    ),
    ScanProfileName.QUICK_LAB: ScanProfileSpec(
        name=ScanProfileName.QUICK_LAB,
        description="Fast TCP connect scan of top 100 ports with service version detection.",
        flags=(
            "-sT",
            "-sV",
            "--top-ports",
            "100",
            "-T4",
            "-n",
            "--max-retries",
            "2",
            "--host-timeout",
            "60s",
            "--stats-every",
            "2s",
            "--reason",
        ),
    ),
    ScanProfileName.STANDARD_SERVICE: ScanProfileSpec(
        name=ScanProfileName.STANDARD_SERVICE,
        description="TCP connect scan of top 1000 ports with service & CPE detection.",
        flags=(
            "-sT",
            "-sV",
            "--version-intensity",
            "5",
            "--top-ports",
            "1000",
            "-T3",
            "-n",
            "--max-retries",
            "2",
            "--host-timeout",
            "90s",
            "--stats-every",
            "2s",
            "--reason",
        ),
    ),
    ScanProfileName.SAFE_NSE_AUDIT: ScanProfileSpec(
        name=ScanProfileName.SAFE_NSE_AUDIT,
        description=(
            "Service detection plus strictly read-only informational NSE scripts "
            "(banner, ssl-cert, http-title, ssh2-enum-algos)."
        ),
        flags=(
            "-sT",
            "-sV",
            "--top-ports",
            "1000",
            "-T3",
            "-n",
            "--max-retries",
            "2",
            "--host-timeout",
            "90s",
            "--stats-every",
            "2s",
            "--script",
            "banner,ssl-cert,http-title,ssh2-enum-algos",
            "--reason",
        ),
    ),
}

_FORBIDDEN_SUBSTRINGS = ("exploit", "brute", "dos", "fuzzer", "intrusive", "-iL")


def get_profile_spec(profile: ScanProfileName | str) -> ScanProfileSpec:
    """Resolve a profile enum or string to a validated ScanProfileSpec."""
    try:
        key = profile if isinstance(profile, ScanProfileName) else ScanProfileName(profile)
    except ValueError as exc:
        allowed = ", ".join(p.value for p in ScanProfileName)
        raise ScannerError(
            f"Unsupported scan profile '{profile}'. Allowed profiles: {allowed}"
        ) from exc
    return DEFENSIVE_PROFILES[key]


def _validate_policy_flags(flags: tuple[str, ...]) -> None:
    """Reject any flag violating non-destructive defensive policy."""
    for flag in flags:
        lowered = flag.lower()
        if any(bad in lowered for bad in _FORBIDDEN_SUBSTRINGS):
            raise ScannerError(f"Profile flag '{flag}' violates defensive policy.")


def build_nmap_command(
    nmap_executable: str,
    profile: ScanProfileName | str,
    scope: ValidatedScope,
) -> list[str]:
    """Construct a safe, non-shell Nmap argument vector streaming XML to stdout."""
    spec = get_profile_spec(profile)
    _validate_policy_flags(spec.flags)

    if not scope.target_tokens:
        raise ScannerError("Cannot build Nmap command without validated target tokens.")

    return [
        nmap_executable,
        *spec.flags,
        "-oX",
        "-",
        *scope.target_tokens,
    ]


def build_stage_command(
    nmap_executable: str,
    profile: ScanProfileName | str,
    target_tokens: list[str],
    stage: str,
    ports: str | None = None,
) -> list[str]:
    """Build a safe stage-specific Nmap command (discovery, port_scan, or service_nse)."""
    spec = get_profile_spec(profile)
    if not target_tokens:
        raise ScannerError(f"Cannot build '{stage}' Nmap command without target tokens.")

    if stage == "discovery":
        flags = DEFENSIVE_PROFILES[ScanProfileName.DISCOVERY].flags
    elif stage == "port_scan":
        if spec.name == ScanProfileName.QUICK_LAB:
            flags = (
                "-sT",
                "--top-ports",
                "100",
                "-Pn",
                "-T4",
                "-n",
                "--max-retries",
                "2",
                "--host-timeout",
                "45s",
                "--stats-every",
                "2s",
                "--reason",
            )
        else:
            flags = (
                "-sT",
                "--top-ports",
                "1000",
                "-Pn",
                "-T3",
                "-n",
                "--max-retries",
                "2",
                "--host-timeout",
                "60s",
                "--stats-every",
                "2s",
                "--reason",
            )
    elif stage == "service_nse":
        if not ports:
            raise ScannerError("Stage 'service_nse' requires discovered open ports.")
        base_flags: list[str] = ["-sT", "-sV", "-Pn", "-n", "--max-retries", "2"]
        if spec.name == ScanProfileName.QUICK_LAB:
            base_flags.extend(["-T4", "--host-timeout", "90s"])
        elif spec.name == ScanProfileName.STANDARD_SERVICE:
            base_flags.extend(
                ["--version-intensity", "5", "-T3", "--host-timeout", "120s"]
            )
        else:
            base_flags.extend(
                [
                    "-T3",
                    "--host-timeout",
                    "120s",
                    "--script",
                    "banner,ssl-cert,http-title,ssh2-enum-algos",
                ]
            )
        base_flags.extend(["-p", ports, "--stats-every", "2s", "--reason"])
        flags = tuple(base_flags)
    else:
        raise ScannerError(f"Unknown scan stage '{stage}'.")

    _validate_policy_flags(flags)
    return [nmap_executable, *flags, "-oX", "-", *target_tokens]
