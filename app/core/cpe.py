"""CPE 2.2 / 2.3 normalization and parsing helpers shared by scanner and correlator."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ParsedCPE:
    """Structured CPE 2.3 components."""

    part: str
    vendor: str
    product: str
    version: str
    update: str = "*"
    raw: str = ""

    @property
    def cpe_23(self) -> str:
        """Render canonical 13-component CPE 2.3 formatted string."""
        return (
            f"cpe:2.3:{self.part}:{self.vendor}:{self.product}:"
            f"{self.version}:{self.update}:*:*:*:*:*:*"
        )


def normalize_cpe_to_23(raw_cpe: str) -> str:
    """Convert CPE 2.2 URI (cpe:/...) or partial CPE 2.3 to canonical CPE 2.3."""
    cleaned = raw_cpe.strip()
    if not cleaned:
        return ""

    if cleaned.startswith("cpe:2.3:"):
        parts = cleaned.split(":")
        # Pad or truncate to standard 13 segments (cpe:2.3:part:vendor:product:ver:upd:...)
        while len(parts) < 13:
            parts.append("*")
        return ":".join(parts[:13])

    if cleaned.startswith("cpe:/"):
        body = cleaned[5:]
        segments = body.split(":")
        part = segments[0] if len(segments) > 0 and segments[0] else "*"
        vendor = segments[1] if len(segments) > 1 and segments[1] else "*"
        product = segments[2] if len(segments) > 2 and segments[2] else "*"
        version = segments[3] if len(segments) > 3 and segments[3] else "*"
        update = segments[4] if len(segments) > 4 and segments[4] else "*"
        return f"cpe:2.3:{part}:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"

    return cleaned


def parse_cpe(raw_cpe: str) -> ParsedCPE | None:
    """Parse a CPE 2.2 or 2.3 string into structured vendor/product/version fields."""
    normalized = normalize_cpe_to_23(raw_cpe)
    if not normalized.startswith("cpe:2.3:"):
        return None
    parts = normalized.split(":")
    if len(parts) < 6:
        return None
    return ParsedCPE(
        part=parts[2] or "*",
        vendor=parts[3] or "*",
        product=parts[4] or "*",
        version=parts[5] or "*",
        update=parts[6] if len(parts) > 6 and parts[6] else "*",
        raw=normalized,
    )
