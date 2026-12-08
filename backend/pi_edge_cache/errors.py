"""Structured domain error hierarchy for pi_edge_cache."""

from __future__ import annotations


class EdgeCacheError(Exception):
    """Base error with HTTP status and machine-readable error code."""

    def __init__(self, message: str, *, code: str = "EDGE_CACHE_ERROR", status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


class UpstreamBaselineError(EdgeCacheError):
    """Raised when pinned unmodified upstream baseline fails cryptographic verification."""

    def __init__(self, message: str, *, code: str = "UPSTREAM_BASELINE_ERROR", status_code: int = 500) -> None:
        super().__init__(message, code=code, status_code=status_code)


class PayloadValidationError(EdgeCacheError):
    """Raised on malformed, oversized, non-RFC-8259 JSON, or invalid HTTP payload."""

    def __init__(self, message: str, *, code: str = "PAYLOAD_VALIDATION_ERROR", status_code: int = 422) -> None:
        super().__init__(message, code=code, status_code=status_code)


class AdmissionRejectedError(EdgeCacheError):
    """Raised when admission firewall blocks pickle gadgets, YAML tags, or prompt injection."""

    def __init__(self, message: str, *, code: str = "ADMISSION_REJECTED", status_code: int = 422) -> None:
        super().__init__(message, code=code, status_code=status_code)


class ThermalCriticalError(EdgeCacheError):
    """Raised when SoC temperature reaches the latched critical threshold."""

    def __init__(self, message: str, *, code: str = "THERMAL_CRITICAL", status_code: int = 503) -> None:
        super().__init__(message, code=code, status_code=status_code)


class MemoryBudgetExceededError(EdgeCacheError):
    """Raised when an entry cannot fit within the 4 GB Pi 4B RAM / cache byte cap."""

    def __init__(self, message: str, *, code: str = "MEMORY_BUDGET_EXCEEDED", status_code: int = 422) -> None:
        super().__init__(message, code=code, status_code=status_code)


class NotFoundError(EdgeCacheError):
    """Raised when a requested preset or resource does not exist."""

    def __init__(self, message: str, *, code: str = "NOT_FOUND", status_code: int = 404) -> None:
        super().__init__(message, code=code, status_code=status_code)
