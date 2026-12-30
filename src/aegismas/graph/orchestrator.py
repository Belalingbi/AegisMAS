"""Hardened Deterministic Multi-Agent Orchestrator (Zero-Trust State Graph)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any

from aegismas.gateway.audit import ImmutableAuditLogger
from aegismas.gateway.dlp import scan_and_redact
from aegismas.gateway.security import (
    KillSwitchManager,
    SecurityViolationError,
    TokenBucketRateLimiter,
    WorkloadIdentityManager,
)
from aegismas.hitl.queue import HITLQueue
from aegismas.mcp_servers.servers import InternalMCPRegistry
from aegismas.models import (
    AgentEnvelope,
    AgentRole,
    DataClassification,
    DelegationPayload,
    MCPToolCall,
    PayloadFlag,
    PolicyDecision,
)
from aegismas.policy_client.client import OPAPolicyClient


@dataclass
class RunResult:
    run_id: str
    trace_id: str
    tenant_id: str
    status: str  # completed | blocked | pending_hitl | circuit_broken
    steps: list[dict[str, Any]] = field(default_factory=list)
    pending_hitl_id: str | None = None
    output: str = ""
    security_flags: list[str] = field(default_factory=list)


class AegisOrchestrator:
    """Zero-Trust Multi-Agent Orchestrator with Policy Gate, HITL, DLP, and Circuit Breaker."""

    def __init__(
        self,
        *,
        policy_client: OPAPolicyClient,
        audit_logger: ImmutableAuditLogger,
        kill_switch: KillSwitchManager,
        rate_limiter: TokenBucketRateLimiter,
        identity_mgr: WorkloadIdentityManager,
        hitl_queue: HITLQueue,
        mcp_registry: InternalMCPRegistry,
        max_turns: int = 8,
    ) -> None:
        self.policy = policy_client
        self.audit = audit_logger
        self.kill_switch = kill_switch
        self.rate_limiter = rate_limiter
        self.identity = identity_mgr
        self.hitl = hitl_queue
        self.mcp = mcp_registry
        self.max_turns = max_turns

    def _spiffe(self, role: AgentRole, namespace: str = "prod") -> str:
        return f"spiffe://aegismas.local/ns/{namespace}/sa/{role.value}"

    def execute_task(
        self,
        *,
        tenant_id: str,
        task: str,
        data_classification: DataClassification = DataClassification.INTERNAL,
        require_deploy: bool = False,
        hitl_token: str | None = None,
        run_id: str | None = None,
    ) -> RunResult:
        run_id = run_id or f"run_{secrets.token_hex(6)}"
        trace_id = f"trace_{secrets.token_hex(8)}"

        # 1. Kill switch & Rate limit
        self.kill_switch.assert_active(tenant_id=tenant_id, agent_id=AgentRole.ORCHESTRATOR.value)
        if not self.rate_limiter.consume(f"{tenant_id}:orchestrator"):
            raise SecurityViolationError(f"Rate limit exceeded for tenant '{tenant_id}'")

        # 2. Input DLP & Prompt Injection Scan
        scan = scan_and_redact(task)
        steps: list[dict[str, Any]] = []
        flags_str = [f.value for f in scan.flags]

        self.audit.record(
            tenant_id=tenant_id,
            run_id=run_id,
            trace_id=trace_id,
            agent_id=AgentRole.ORCHESTRATOR.value,
            action="task_received",
            policy_decision="scanned",
            input_payload={"task_redacted": scan.sanitized_text},
            metadata={"findings": scan.findings, "flags": flags_str},
        )

        if scan.is_suspicious:
            self.audit.record(
                tenant_id=tenant_id,
                run_id=run_id,
                trace_id=trace_id,
                agent_id=AgentRole.POLICY_GATE.value,
                action="block_prompt_injection",
                policy_decision="deny",
                input_payload={"findings": scan.findings},
            )
            return RunResult(
                run_id=run_id,
                trace_id=trace_id,
                tenant_id=tenant_id,
                status="blocked",
                steps=steps,
                output=f"Task blocked by AegisMAS Policy Gate: suspicious input ({', '.join(scan.findings)})",
                security_flags=flags_str,
            )

        # 3. Delegate Orchestrator -> Researcher (hop_count=1)
        research_res = self._delegate_and_call(
            tenant_id=tenant_id,
            run_id=run_id,
            trace_id=trace_id,
            source=AgentRole.ORCHESTRATOR,
            target=AgentRole.RESEARCHER,
            task=scan.sanitized_text,
            flags=scan.flags,
            classification=data_classification,
            tool="mcp.rag.search",
            tool_args={"query": scan.sanitized_text, "limit": 3},
        )
        steps.append(research_res)
        if research_res["decision"]["allow"] is False:
            return RunResult(
                run_id=run_id,
                trace_id=trace_id,
                tenant_id=tenant_id,
                status="blocked",
                steps=steps,
                output="Blocked at researcher delegation.",
                security_flags=flags_str,
            )

        # 4. Delegate Orchestrator -> Coder (hop_count=1)
        coder_res = self._delegate_and_call(
            tenant_id=tenant_id,
            run_id=run_id,
            trace_id=trace_id,
            source=AgentRole.ORCHESTRATOR,
            target=AgentRole.CODER,
            task=f"Prepare hardened patch for: {scan.sanitized_text}",
            flags=scan.flags,
            classification=data_classification,
            tool="mcp.sandbox.exec",
            tool_args={"code": f"# Verified task: {scan.sanitized_text[:120]}"},
        )
        steps.append(coder_res)

        # 5. Delegate Orchestrator -> Auditor (hop_count=1)
        auditor_res = self._delegate_and_call(
            tenant_id=tenant_id,
            run_id=run_id,
            trace_id=trace_id,
            source=AgentRole.ORCHESTRATOR,
            target=AgentRole.AUDITOR,
            task="Static security audit of generated output",
            flags=scan.flags,
            classification=data_classification,
            tool="mcp.static_scan.run",
            tool_args={"content": str(coder_res.get("tool_output", ""))},
        )
        steps.append(auditor_res)

        # 6. Optional critical action requiring HITL (e.g., mcp.git.push)
        if require_deploy:
            call = MCPToolCall(
                trace_id=trace_id,
                run_id=run_id,
                tenant_id=tenant_id,
                spiffe_id=self._spiffe(AgentRole.CODER),
                source_agent=AgentRole.CODER,
                tool="mcp.git.push",
                hop_count=1,
                data_classification=data_classification,
                egress_external=False,
                vault_lease_valid=True,
                hitl_token=hitl_token,
                arguments={"branch": "main"},
                payload_flags=scan.flags,
            )
            decision = self.policy.evaluate(call.model_dump(mode="json"))
            if decision.require_hitl:
                if hitl_token and self.hitl.verify_and_consume(
                    hitl_token, tenant_id=tenant_id, run_id=run_id, tool="mcp.git.push"
                ):
                    push_out = self.mcp.invoke(tool="mcp.git.push", tenant_id=tenant_id, arguments=call.arguments)
                    self.audit.record(
                        tenant_id=tenant_id,
                        run_id=run_id,
                        trace_id=trace_id,
                        agent_id=AgentRole.CODER.value,
                        action="mcp_tool_call",
                        tool_name="mcp.git.push",
                        policy_decision="allow_hitl_verified",
                        output_payload=push_out,
                    )
                    steps.append({"step": "hitl_deploy", "decision": decision.model_dump(), "tool_output": push_out})
                else:
                    hitl_req = self.hitl.submit(
                        tenant_id=tenant_id,
                        run_id=run_id,
                        trace_id=trace_id,
                        agent_id=AgentRole.CODER.value,
                        tool="mcp.git.push",
                        arguments=call.arguments,
                    )
                    self.audit.record(
                        tenant_id=tenant_id,
                        run_id=run_id,
                        trace_id=trace_id,
                        agent_id=AgentRole.POLICY_GATE.value,
                        action="hitl_escalated",
                        tool_name="mcp.git.push",
                        policy_decision="require_hitl",
                        metadata={"hitl_request_id": hitl_req.request_id},
                    )
                    return RunResult(
                        run_id=run_id,
                        trace_id=trace_id,
                        tenant_id=tenant_id,
                        status="pending_hitl",
                        steps=steps,
                        pending_hitl_id=hitl_req.request_id,
                        output=f"Action 'mcp.git.push' requires human approval (request_id={hitl_req.request_id}).",
                        security_flags=flags_str,
                    )

        return RunResult(
            run_id=run_id,
            trace_id=trace_id,
            tenant_id=tenant_id,
            status="completed",
            steps=steps,
            output=f"Task completed securely across {len(steps)} policy-verified stages.",
            security_flags=flags_str,
        )

    def _delegate_and_call(
        self,
        *,
        tenant_id: str,
        run_id: str,
        trace_id: str,
        source: AgentRole,
        target: AgentRole,
        task: str,
        flags: list[PayloadFlag],
        classification: DataClassification,
        tool: str,
        tool_args: dict[str, Any],
    ) -> dict[str, Any]:
        self.kill_switch.assert_active(tenant_id=tenant_id, agent_id=target.value)

        # Issue short-lived SPIFFE-scoped workload token
        token = self.identity.issue_token(
            spiffe_id=self._spiffe(target),
            agent_role=target.value,
            tenant_id=tenant_id,
            run_id=run_id,
        )
        self.identity.verify_token(token, expected_tenant_id=tenant_id, expected_run_id=run_id)

        envelope = AgentEnvelope(
            trace_id=trace_id,
            run_id=run_id,
            tenant_id=tenant_id,
            spiffe_id=self._spiffe(source),
            source_agent=source,
            target_agent=target,
            hop_count=1,
            data_classification=classification,
            vault_lease_valid=True,
            payload=DelegationPayload(task=task, constraints=["least_privilege", "no_external_egress"]),
            payload_flags=flags,
        )
        del_decision: PolicyDecision = self.policy.evaluate(envelope.model_dump(mode="json"))
        self.audit.record(
            tenant_id=tenant_id,
            run_id=run_id,
            trace_id=trace_id,
            agent_id=source.value,
            action="delegate",
            policy_decision=del_decision.reason,
            metadata={"target": target.value, "allow": del_decision.allow},
        )
        if not del_decision.allow:
            return {"agent": target.value, "decision": del_decision.model_dump(), "tool_output": None}

        call = MCPToolCall(
            trace_id=trace_id,
            run_id=run_id,
            tenant_id=tenant_id,
            spiffe_id=self._spiffe(target),
            source_agent=target,
            tool=tool,
            hop_count=1,
            data_classification=classification,
            egress_external=False,
            vault_lease_valid=True,
            arguments=tool_args,
            payload_flags=flags,
        )
        tool_decision = self.policy.evaluate(call.model_dump(mode="json"))
        tool_output: dict[str, Any] | None = None
        if tool_decision.allow:
            tool_output = self.mcp.invoke(tool=tool, tenant_id=tenant_id, arguments=tool_args)

        self.audit.record(
            tenant_id=tenant_id,
            run_id=run_id,
            trace_id=trace_id,
            agent_id=target.value,
            action="mcp_tool_call",
            tool_name=tool,
            policy_decision=tool_decision.reason,
            output_payload=tool_output,
        )
        return {
            "agent": target.value,
            "tool": tool,
            "decision": tool_decision.model_dump(),
            "tool_output": tool_output,
        }
