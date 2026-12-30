"""Human-in-the-Loop (HITL) Approval Queue with cryptographic signatures & anti-replay."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CONSUMED = "consumed"


@dataclass
class HITLRequest:
    request_id: str
    tenant_id: str
    run_id: str
    trace_id: str
    agent_id: str
    tool: str
    arguments: dict[str, Any]
    created_at: float
    expires_at: float
    status: ApprovalStatus = ApprovalStatus.PENDING
    approver_id: str | None = None
    signature: str | None = None
    nonce: str = field(default_factory=lambda: secrets.token_hex(16))


class HITLQueue:
    """Thread-safe HITL approval queue with HMAC-SHA256 signed single-use tokens."""

    def __init__(self, signing_key: str | None = None, default_ttl_seconds: int = 300) -> None:
        self._key = (signing_key or secrets.token_urlsafe(32)).encode("utf-8")
        self._ttl = default_ttl_seconds
        self._lock = threading.Lock()
        self._requests: dict[str, HITLRequest] = {}
        self._consumed_nonces: set[str] = set()

    def _sign(self, req: HITLRequest) -> str:
        msg = f"{req.request_id}|{req.tenant_id}|{req.run_id}|{req.tool}|{req.nonce}|{int(req.expires_at)}"
        return hmac.new(self._key, msg.encode("utf-8"), hashlib.sha256).hexdigest()

    def submit(
        self,
        *,
        tenant_id: str,
        run_id: str,
        trace_id: str,
        agent_id: str,
        tool: str,
        arguments: dict[str, Any],
        ttl_seconds: int | None = None,
    ) -> HITLRequest:
        now = time.time()
        ttl = ttl_seconds if ttl_seconds is not None else self._ttl
        req = HITLRequest(
            request_id=f"hitl_{secrets.token_hex(8)}",
            tenant_id=tenant_id,
            run_id=run_id,
            trace_id=trace_id,
            agent_id=agent_id,
            tool=tool,
            arguments=arguments,
            created_at=now,
            expires_at=now + ttl,
        )
        with self._lock:
            self._requests[req.request_id] = req
        return req

    def approve(self, request_id: str, *, approver_id: str) -> str:
        """Approve a pending request and return a single-use cryptographic approval token."""
        now = time.time()
        with self._lock:
            req = self._requests.get(request_id)
            if req is None:
                raise KeyError(f"Unknown HITL request '{request_id}'")
            if now > req.expires_at:
                req.status = ApprovalStatus.EXPIRED
                raise PermissionError("HITL request has expired")
            if req.status != ApprovalStatus.PENDING:
                raise PermissionError(f"HITL request is not pending (status={req.status.value})")
            req.status = ApprovalStatus.APPROVED
            req.approver_id = approver_id
            req.signature = self._sign(req)
            return f"{req.request_id}:{req.signature}"

    def reject(self, request_id: str, *, approver_id: str) -> None:
        with self._lock:
            req = self._requests.get(request_id)
            if req is None:
                raise KeyError(f"Unknown HITL request '{request_id}'")
            req.status = ApprovalStatus.REJECTED
            req.approver_id = approver_id

    def verify_and_consume(
        self,
        token: str,
        *,
        tenant_id: str,
        run_id: str,
        tool: str,
    ) -> bool:
        """Verify approval token binding, expiration, and single-use nonce."""
        if ":" not in token:
            return False
        request_id, sig = token.split(":", 1)
        now = time.time()
        with self._lock:
            req = self._requests.get(request_id)
            if req is None:
                return False
            if req.status != ApprovalStatus.APPROVED:
                return False
            if now > req.expires_at:
                req.status = ApprovalStatus.EXPIRED
                return False
            if req.tenant_id != tenant_id or req.run_id != run_id or req.tool != tool:
                return False
            if req.nonce in self._consumed_nonces:
                return False
            expected_sig = self._sign(req)
            if not hmac.compare_digest(sig, expected_sig):
                return False
            self._consumed_nonces.add(req.nonce)
            req.status = ApprovalStatus.CONSUMED
            return True

    def list_requests(self, *, tenant_id: str | None = None) -> list[HITLRequest]:
        with self._lock:
            reqs = list(self._requests.values())
        if tenant_id is not None:
            reqs = [r for r in reqs if r.tenant_id == tenant_id]
        return reqs
