"""Zero-Trust Identity (SPIFFE-scoped JWT), Rate Limiter, and Kill Switch."""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass

import jwt


class SecurityViolationError(PermissionError):
    """Raised when a security control (auth, rate limit, kill-switch) blocks execution."""


class KillSwitchManager:
    """Global, per-tenant, and per-agent emergency kill switch."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._global_killed = False
        self._killed_tenants: set[str] = set()
        self._killed_agents: set[str] = set()
        self._reasons: dict[str, str] = {}

    def engage_global(self, reason: str = "emergency_stop") -> None:
        with self._lock:
            self._global_killed = True
            self._reasons["global"] = reason

    def release_global(self) -> None:
        with self._lock:
            self._global_killed = False
            self._reasons.pop("global", None)

    def kill_tenant(self, tenant_id: str, reason: str = "tenant_suspended") -> None:
        with self._lock:
            self._killed_tenants.add(tenant_id)
            self._reasons[f"tenant:{tenant_id}"] = reason

    def revive_tenant(self, tenant_id: str) -> None:
        with self._lock:
            self._killed_tenants.discard(tenant_id)
            self._reasons.pop(f"tenant:{tenant_id}", None)

    def kill_agent(self, agent_id: str, reason: str = "agent_quarantined") -> None:
        with self._lock:
            self._killed_agents.add(agent_id)
            self._reasons[f"agent:{agent_id}"] = reason

    def revive_agent(self, agent_id: str) -> None:
        with self._lock:
            self._killed_agents.discard(agent_id)
            self._reasons.pop(f"agent:{agent_id}", None)

    def assert_active(self, *, tenant_id: str, agent_id: str | None = None) -> None:
        with self._lock:
            if self._global_killed:
                raise SecurityViolationError(f"Global kill switch engaged: {self._reasons.get('global')}")
            if tenant_id in self._killed_tenants:
                raise SecurityViolationError(f"Tenant '{tenant_id}' kill switch engaged: {self._reasons.get(f'tenant:{tenant_id}')}")
            if agent_id and agent_id in self._killed_agents:
                raise SecurityViolationError(f"Agent '{agent_id}' kill switch engaged: {self._reasons.get(f'agent:{agent_id}')}")

    def status(self) -> dict[str, object]:
        with self._lock:
            return {
                "global_killed": self._global_killed,
                "killed_tenants": sorted(self._killed_tenants),
                "killed_agents": sorted(self._killed_agents),
                "reasons": dict(self._reasons),
            }


@dataclass
class _Bucket:
    tokens: float
    last_refill: float


class TokenBucketRateLimiter:
    """Thread-safe per-key token-bucket rate limiter (anti-DoS / token-flooding)."""

    def __init__(self, rate_per_second: float = 10.0, burst_capacity: int = 20) -> None:
        self._rate = rate_per_second
        self._capacity = float(burst_capacity)
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def consume(self, key: str, tokens: float = 1.0) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = _Bucket(tokens=self._capacity, last_refill=now)
                self._buckets[key] = bucket
            elapsed = max(0.0, now - bucket.last_refill)
            bucket.tokens = min(self._capacity, bucket.tokens + elapsed * self._rate)
            bucket.last_refill = now
            if bucket.tokens >= tokens:
                bucket.tokens -= tokens
                return True
            return False


class WorkloadIdentityManager:
    """Issues and verifies short-lived, task-scoped SPIFFE-aligned JWTs."""

    def __init__(self, signing_secret: str | None = None, default_ttl_seconds: int = 120) -> None:
        self._secret = signing_secret or secrets.token_urlsafe(32)
        self._ttl = default_ttl_seconds

    def issue_token(
        self,
        *,
        spiffe_id: str,
        agent_role: str,
        tenant_id: str,
        run_id: str,
        ttl_seconds: int | None = None,
    ) -> str:
        now = int(time.time())
        ttl = ttl_seconds if ttl_seconds is not None else self._ttl
        payload = {
            "sub": spiffe_id,
            "role": agent_role,
            "tenant_id": tenant_id,
            "run_id": run_id,
            "iat": now,
            "exp": now + ttl,
            "jti": secrets.token_hex(12),
        }
        return jwt.encode(payload, self._secret, algorithm="HS256")

    def verify_token(
        self,
        token: str,
        *,
        expected_tenant_id: str | None = None,
        expected_run_id: str | None = None,
    ) -> dict[str, object]:
        try:
            claims = jwt.decode(token, self._secret, algorithms=["HS256"])
        except jwt.PyJWTError as exc:
            raise SecurityViolationError(f"Invalid or expired workload token: {exc}") from exc

        if expected_tenant_id and claims.get("tenant_id") != expected_tenant_id:
            raise SecurityViolationError("Workload token tenant_id mismatch")
        if expected_run_id and claims.get("run_id") != expected_run_id:
            raise SecurityViolationError("Workload token run_id mismatch")
        return claims
