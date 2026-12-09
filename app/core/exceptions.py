"""Domain-specific exception hierarchy for NetTrace."""


class NetTraceError(Exception):
    """Base exception for all NetTrace domain errors."""


class ScopeViolationError(NetTraceError):
    """Raised when a scan target falls outside authorized lab boundaries."""


class ScannerError(NetTraceError):
    """Raised when Nmap execution fails or the scanner binary is unavailable."""


class ScanCancelledError(ScannerError):
    """Raised when an active scan is terminated by user request."""


class ParseError(NetTraceError):
    """Raised when scan output XML/JSON cannot be parsed safely."""


class FeedError(NetTraceError):
    """Raised when threat-intelligence feed synchronization fails."""
