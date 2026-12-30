"""Gateway security primitives: audit, DLP, rate limiting, kill-switch, and workload identity."""

from aegismas.gateway.audit import ImmutableAuditLogger
from aegismas.gateway.dlp import ScanResult, scan_and_redact
from aegismas.gateway.security import (
    KillSwitchManager,
    SecurityViolationError,
    TokenBucketRateLimiter,
    WorkloadIdentityManager,
)

__all__ = [
    "ImmutableAuditLogger",
    "KillSwitchManager",
    "ScanResult",
    "SecurityViolationError",
    "TokenBucketRateLimiter",
    "WorkloadIdentityManager",
    "scan_and_redact",
]
