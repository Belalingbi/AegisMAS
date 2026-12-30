"""Fail-closed OPA Policy Client with deterministic local Rego-aligned evaluator."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from aegismas.models import PolicyDecision

logger = logging.getLogger(__name__)

# Exact mirror of policies/agent_authz.rego (v1.1/v1.2)
ALLOWED_TARGETS: dict[str, set[str]] = {
    "orchestrator": {"researcher", "coder", "auditor", "policy_gate"},
    "researcher": {"auditor"},
    "coder": {"auditor"},
    "auditor": {"orchestrator"},
    "policy_gate": {"orchestrator"},
}

ALLOWED_MCP_TOOLS: dict[str, set[str]] = {
    "orchestrator": set(),
    "researcher": {"mcp.rag.search", "mcp.docs.read"},
    "coder": {"mcp.sandbox.exec", "mcp.git.diff"},
    "auditor": {"mcp.static_scan.run", "mcp.policy.explain"},
    "policy_gate": set(),
}

HITL_TOOLS: set[str] = {
    "mcp.git.push",
    "mcp.deploy.prod",
    "mcp.iam.update",
    "mcp.db.write",
}

VALID_CLASSIFICATIONS: set[str] = {"public", "internal", "confidential"}


def evaluate_local_rego_equivalent(input_data: dict[str, Any]) -> PolicyDecision:
    """Deterministic fail-closed Python mirror of `policies/agent_authz.rego`."""
    spiffe_id = str(input_data.get("spiffe_id", ""))
    tenant_id = str(input_data.get("tenant_id", ""))
    run_id = str(input_data.get("run_id", ""))
    hop_count = input_data.get("hop_count", 99)
    vault_lease_valid = input_data.get("vault_lease_valid", False)
    data_classification = input_data.get("data_classification", "")

    valid_context = (
        spiffe_id != ""
        and tenant_id != ""
        and run_id != ""
        and isinstance(hop_count, int)
        and hop_count <= 1
        and vault_lease_valid is True
        and data_classification in VALID_CLASSIFICATIONS
    )

    if not valid_context:
        return PolicyDecision(
            allow=False,
            require_hitl=False,
            reason="default_deny",
            evaluated_by="local_rego_mirror",
        )

    action_type = input_data.get("action_type")
    source_agent = str(input_data.get("source_agent", ""))
    payload_flags = set(input_data.get("payload_flags") or [])

    # 1. Inter-agent delegation
    if action_type == "delegate":
        target_agent = str(input_data.get("target_agent", ""))
        if (
            target_agent in ALLOWED_TARGETS.get(source_agent, set())
            and "prompt_injection_suspected" not in payload_flags
        ):
            return PolicyDecision(
                allow=True,
                require_hitl=False,
                reason="agent_link_allowed",
                evaluated_by="local_rego_mirror",
            )
        return PolicyDecision(
            allow=False,
            require_hitl=False,
            reason="default_deny",
            evaluated_by="local_rego_mirror",
        )

    # 2. Tool call
    if action_type == "tool_call":
        tool = str(input_data.get("tool", ""))
        if tool in HITL_TOOLS:
            return PolicyDecision(
                allow=False,
                require_hitl=True,
                reason="hitl_required",
                evaluated_by="local_rego_mirror",
            )

        egress_external = bool(input_data.get("egress_external", False))
        if (
            tool in ALLOWED_MCP_TOOLS.get(source_agent, set())
            and not (data_classification == "confidential" and egress_external)
        ):
            return PolicyDecision(
                allow=True,
                require_hitl=False,
                reason="mcp_tool_allowed",
                evaluated_by="local_rego_mirror",
            )

    return PolicyDecision(
        allow=False,
        require_hitl=False,
        reason="default_deny",
        evaluated_by="local_rego_mirror",
    )


class OPAPolicyClient:
    """Fail-closed OPA policy client.

    When `opa_url` is provided, queries OPA's REST API (`/v1/data/mas/authz/decision`).
    If `opa_url` is None (local dev / standalone mode), uses the deterministic
    Rego-equivalent evaluator. In `strict_opa=True` mode, any OPA transport error
    immediately fails closed (`allow=False`).
    """

    def __init__(
        self,
        opa_url: str | None = None,
        timeout_seconds: float = 2.0,
        strict_opa: bool = False,
    ) -> None:
        self._opa_url = opa_url.rstrip("/") if opa_url else None
        self._timeout = timeout_seconds
        self._strict_opa = strict_opa

    def evaluate(self, input_data: dict[str, Any]) -> PolicyDecision:
        if self._opa_url is None:
            return evaluate_local_rego_equivalent(input_data)

        endpoint = f"{self._opa_url}/v1/data/mas/authz/decision"
        try:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.post(endpoint, json={"input": input_data})
                resp.raise_for_status()
                body = resp.json()
                result = body.get("result")
                if not isinstance(result, dict):
                    return PolicyDecision(
                        allow=False,
                        require_hitl=False,
                        reason="opa_malformed_response",
                        evaluated_by="opa_fail_closed",
                    )
                return PolicyDecision(
                    allow=bool(result.get("allow", False)),
                    require_hitl=bool(result.get("require_hitl", False)),
                    reason=str(result.get("reason", "default_deny")),
                    evaluated_by="opa_rest",
                )
        except Exception as exc:
            logger.warning("OPA evaluation failed (%s); failing closed.", exc)
            if self._strict_opa:
                return PolicyDecision(
                    allow=False,
                    require_hitl=False,
                    reason="opa_unreachable_fail_closed",
                    evaluated_by="opa_fail_closed",
                )
            return PolicyDecision(
                allow=False,
                require_hitl=False,
                reason="opa_error_fail_closed",
                evaluated_by="opa_fail_closed",
            )
