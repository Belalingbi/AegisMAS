"""Tamper-evident hash-chained JSON audit log (WORM-ready)."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


class ImmutableAuditLogger:
    """Append-only, hash-chained structured JSON audit logger.

    Every entry includes `prev_hash` and `entry_hash` so any tampering or
    deletion in the audit trail is cryptographically detectable.
    """

    GENESIS_HASH = "0" * 64

    def __init__(self, log_path: Path | None = None) -> None:
        self._lock = threading.Lock()
        self._entries: list[dict[str, Any]] = []
        self._last_hash = self.GENESIS_HASH
        self._log_path = log_path
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        *,
        tenant_id: str,
        run_id: str,
        trace_id: str,
        agent_id: str,
        action: str,
        policy_decision: str,
        tool_name: str | None = None,
        input_payload: Any = None,
        output_payload: Any = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a new immutable audit event."""
        with self._lock:
            entry: dict[str, Any] = {
                "seq": len(self._entries),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tenant_id": tenant_id,
                "run_id": run_id,
                "trace_id": trace_id,
                "agent_id": agent_id,
                "action": action,
                "tool_name": tool_name,
                "policy_decision": policy_decision,
                "hash_input": _sha256_hex(json.dumps(input_payload, sort_keys=True, default=str)),
                "hash_output": _sha256_hex(json.dumps(output_payload, sort_keys=True, default=str)),
                "metadata": metadata or {},
                "prev_hash": self._last_hash,
            }
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            entry_hash = _sha256_hex(canonical)
            entry["entry_hash"] = entry_hash

            self._entries.append(entry)
            self._last_hash = entry_hash

            if self._log_path is not None:
                with self._log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, separators=(",", ":")) + "\n")

            return entry

    def get_entries(self, *, tenant_id: str | None = None, run_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            result = list(self._entries)
        if tenant_id is not None:
            result = [e for e in result if e["tenant_id"] == tenant_id]
        if run_id is not None:
            result = [e for e in result if e["run_id"] == run_id]
        return result

    def verify_chain(self) -> bool:
        """Verify cryptographic integrity of the entire audit chain."""
        with self._lock:
            prev = self.GENESIS_HASH
            for entry in self._entries:
                if entry.get("prev_hash") != prev:
                    return False
                recorded_hash = entry.get("entry_hash")
                body = {k: v for k, v in entry.items() if k != "entry_hash"}
                expected = _sha256_hex(json.dumps(body, sort_keys=True, separators=(",", ":")))
                if recorded_hash != expected:
                    return False
                prev = recorded_hash
            return True
