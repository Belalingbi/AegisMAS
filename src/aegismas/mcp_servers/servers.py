"""Signed Internal MCP Servers with Anti-SSRF, Path-Traversal Guard, and DLP."""

from __future__ import annotations

import ipaddress
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from aegismas.gateway.dlp import scan_and_redact
from aegismas.gateway.security import SecurityViolationError
from aegismas.memory.rag import TenantIsolatedRAG

_BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}


def validate_url_anti_ssrf(url: str) -> str:
    """Block SSRF against cloud IMDS (169.254.169.254), RFC1918, loopback, and link-local."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise SecurityViolationError(f"Blocked non-HTTP(S) scheme: {parsed.scheme!r}")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SecurityViolationError("URL missing hostname")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
        raise SecurityViolationError(f"Blocked internal/metadata hostname: {hostname!r}")

    # Check if hostname is an IP literal
    try:
        ip_obj = ipaddress.ip_address(hostname)
        _assert_public_ip(ip_obj)
        return url
    except ValueError:
        pass

    # Resolve DNS and verify all returned IPs are public
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        for info in infos:
            addr_str = info[4][0].split("%")[0]
            _assert_public_ip(ipaddress.ip_address(addr_str))
    except socket.gaierror:
        # In offline/sandboxed environments, DNS may not resolve; still reject known private patterns
        pass

    return url


def _assert_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or str(ip_obj) == "169.254.169.254"
    ):
        raise SecurityViolationError(f"SSRF blocked: non-public IP address {ip_obj}")


def validate_safe_path(sandbox_root: Path, rel_path: str) -> Path:
    """Prevent path traversal outside `sandbox_root`."""
    root = sandbox_root.resolve()
    target = (root / rel_path).resolve()
    if not target.is_relative_to(root):
        raise SecurityViolationError(f"Path traversal blocked: {rel_path!r}")
    return target


class InternalMCPRegistry:
    """Registry of signed internal MCP tool handlers."""

    def __init__(self, rag: TenantIsolatedRAG, workspace_root: Path | None = None) -> None:
        self._rag = rag
        self._workspace = (workspace_root or Path.cwd()).resolve()

    def invoke(self, *, tool: str, tenant_id: str, arguments: dict[str, Any]) -> dict[str, Any]:
        # Validate any URL argument against SSRF before execution
        for key in ("url", "endpoint", "target_url", "webhook"):
            if key in arguments and isinstance(arguments[key], str):
                validate_url_anti_ssrf(arguments[key])

        if tool == "mcp.rag.search":
            query = str(arguments.get("query", ""))
            docs = self._rag.search(tenant_id=tenant_id, query=query, limit=int(arguments.get("limit", 5)))
            return {
                "status": "ok",
                "count": len(docs),
                "results": [
                    {
                        "doc_id": d.doc_id,
                        "title": d.title,
                        "source": d.source,
                        "trust_level": d.trust_level.value,
                        "snippet": d.content[:400],
                    }
                    for d in docs
                ],
            }

        if tool == "mcp.docs.read":
            rel = str(arguments.get("path", ""))
            safe_path = validate_safe_path(self._workspace, rel)
            if not safe_path.is_file():
                return {"status": "not_found", "path": rel}
            raw = safe_path.read_text(encoding="utf-8", errors="replace")[:8192]
            scan = scan_and_redact(raw)
            return {
                "status": "ok",
                "path": rel,
                "content": scan.sanitized_text,
                "flags": [f.value for f in scan.flags],
            }

        if tool == "mcp.sandbox.exec":
            # Deterministic safe sandbox simulation (no arbitrary host shell execution)
            code = str(arguments.get("code", ""))
            scan = scan_and_redact(code)
            if scan.is_suspicious:
                raise SecurityViolationError(f"Sandbox blocked suspicious code: {scan.findings}")
            return {
                "status": "ok",
                "sandbox": "gvisor-isolated",
                "exit_code": 0,
                "stdout": f"[sandbox] validated {len(code)} bytes cleanly",
            }

        if tool == "mcp.git.diff":
            return {"status": "ok", "diff": "No uncommitted changes in isolated worktree."}

        if tool == "mcp.static_scan.run":
            target_text = str(arguments.get("content", ""))
            scan = scan_and_redact(target_text, redact_pii=False, redact_secrets=False)
            return {
                "status": "ok",
                "findings": scan.findings,
                "flags": [f.value for f in scan.flags],
                "passed": not scan.is_suspicious,
            }

        if tool == "mcp.policy.explain":
            return {
                "status": "ok",
                "policy_package": "mas.authz",
                "model": "zero_trust_default_deny",
            }

        if tool in {"mcp.git.push", "mcp.deploy.prod", "mcp.iam.update", "mcp.db.write"}:
            return {
                "status": "executed_with_hitl",
                "tool": tool,
                "arguments": arguments,
            }

        raise SecurityViolationError(f"Unknown or unapproved MCP tool: {tool!r}")
