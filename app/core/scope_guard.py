"""Defensive target scope validation for isolated lab environments."""

import ipaddress
from dataclasses import dataclass

from app.core.exceptions import ScopeViolationError

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class ValidatedScope:
    """Normalized, authorized scan target specification."""

    raw_target: str
    networks: tuple[IPNetwork, ...]
    total_hosts: int

    @property
    def target_tokens(self) -> list[str]:
        """Return canonical string tokens safe to pass to Nmap."""
        return [
            str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
            for net in self.networks
        ]


def parse_allowed_networks(allowed_cidrs: list[str]) -> list[IPNetwork]:
    """Parse configured allowlist CIDRs into strict IP network objects."""
    if not allowed_cidrs:
        raise ScopeViolationError("No allowed lab CIDRs are configured.")

    networks: list[IPNetwork] = []
    for cidr in allowed_cidrs:
        try:
            networks.append(ipaddress.ip_network(cidr.strip(), strict=False))
        except ValueError as exc:
            raise ScopeViolationError(f"Invalid configured allowlist CIDR '{cidr}': {exc}") from exc
    return networks


def _validate_single_network(
    token: str,
    allowed_networks: list[IPNetwork] | None,
    allow_private_only: bool,
) -> IPNetwork:
    """Parse and validate a single IP or CIDR token against safety rules."""
    cleaned = token.strip()
    if not cleaned:
        raise ScopeViolationError("Empty target token is not permitted.")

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

    if allowed_networks:
        same_family = (
            allowed for allowed in allowed_networks if type(target_net) is type(allowed)
        )
        if not any(target_net.subnet_of(allowed) for allowed in same_family):
            allowed_str = ", ".join(str(n) for n in allowed_networks)
            raise ScopeViolationError(
                f"Target '{cleaned}' is outside authorized CIDRs ({allowed_str})."
            )

    return target_net


def validate_target_spec(
    target_spec: str,
    allowed_cidrs: list[str] | None = None,
    allow_private_only: bool = False,
    max_scan_hosts: int = 4096,
) -> ValidatedScope:
    """Validate a comma- or whitespace-separated target IP/CIDR specification."""
    if not target_spec or not target_spec.strip():
        raise ScopeViolationError("Target specification cannot be empty.")

    allowed_networks = parse_allowed_networks(allowed_cidrs) if allowed_cidrs else None
    raw_tokens = [tok for part in target_spec.split(",") for tok in part.split() if tok.strip()]
    if not raw_tokens:
        raise ScopeViolationError("Target specification contains no valid targets.")

    validated: list[IPNetwork] = []
    seen: set[str] = set()
    total_hosts = 0

    for tok in raw_tokens:
        net = _validate_single_network(tok, allowed_networks, allow_private_only)
        key = str(net)
        if key not in seen:
            seen.add(key)
            validated.append(net)
            total_hosts += net.num_addresses

    if total_hosts > max_scan_hosts:
        raise ScopeViolationError(
            f"Target scope covers {total_hosts} addresses, "
            f"exceeding max_scan_hosts={max_scan_hosts}."
        )

    return ValidatedScope(
        raw_target=target_spec.strip(),
        networks=tuple(validated),
        total_hosts=total_hosts,
    )
