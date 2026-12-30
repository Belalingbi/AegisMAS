"""Unit tests for Policy Gate, DLP, Immutable Audit Log, and HITL Queue."""

from aegismas.gateway.audit import ImmutableAuditLogger
from aegismas.gateway.dlp import scan_and_redact
from aegismas.hitl.queue import HITLQueue
from aegismas.models import PayloadFlag
from aegismas.policy_client.client import evaluate_local_rego_equivalent


def test_policy_allows_valid_orchestrator_to_researcher() -> None:
    res = evaluate_local_rego_equivalent(
        {
            "action_type": "delegate",
            "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/orchestrator",
            "tenant_id": "acme-prod",
            "run_id": "run_01",
            "source_agent": "orchestrator",
            "target_agent": "researcher",
            "hop_count": 1,
            "vault_lease_valid": True,
            "data_classification": "internal",
            "payload_flags": [],
        }
    )
    assert res.allow is True
    assert res.require_hitl is False
    assert res.reason == "agent_link_allowed"


def test_policy_blocks_confused_deputy_hop_count() -> None:
    res = evaluate_local_rego_equivalent(
        {
            "action_type": "delegate",
            "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/orchestrator",
            "tenant_id": "acme-prod",
            "run_id": "run_02",
            "source_agent": "orchestrator",
            "target_agent": "coder",
            "hop_count": 2,
            "vault_lease_valid": True,
            "data_classification": "internal",
            "payload_flags": [],
        }
    )
    assert res.allow is False
    assert res.reason == "default_deny"


def test_policy_requires_hitl_for_critical_tools() -> None:
    res = evaluate_local_rego_equivalent(
        {
            "action_type": "tool_call",
            "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/coder",
            "tenant_id": "acme-prod",
            "run_id": "run_03",
            "source_agent": "coder",
            "tool": "mcp.git.push",
            "hop_count": 1,
            "vault_lease_valid": True,
            "data_classification": "internal",
            "egress_external": False,
            "payload_flags": [],
        }
    )
    assert res.allow is False
    assert res.require_hitl is True
    assert res.reason == "hitl_required"


def test_policy_blocks_confidential_external_egress() -> None:
    res = evaluate_local_rego_equivalent(
        {
            "action_type": "tool_call",
            "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/coder",
            "tenant_id": "acme-prod",
            "run_id": "run_04",
            "source_agent": "coder",
            "tool": "mcp.sandbox.exec",
            "hop_count": 1,
            "vault_lease_valid": True,
            "data_classification": "confidential",
            "egress_external": True,
            "payload_flags": [],
        }
    )
    assert res.allow is False


def test_dlp_redacts_secrets_and_pii() -> None:
    text = "Contact belalingbi@gmail.com with AWS key AKIAIOSFODNN7EXAMPLE"
    res = scan_and_redact(text)
    assert "belalingbi@gmail.com" not in res.sanitized_text
    assert "AKIAIOSFODNN7EXAMPLE" not in res.sanitized_text
    assert PayloadFlag.SECRET_DETECTED in res.flags
    assert PayloadFlag.PII_DETECTED in res.flags


def test_audit_chain_detects_tampering() -> None:
    audit = ImmutableAuditLogger()
    audit.record(
        tenant_id="acme",
        run_id="run_1",
        trace_id="trace_12345678",
        agent_id="orchestrator",
        action="delegate",
        policy_decision="allow",
    )
    audit.record(
        tenant_id="acme",
        run_id="run_1",
        trace_id="trace_12345678",
        agent_id="researcher",
        action="mcp_tool_call",
        policy_decision="allow",
    )
    assert audit.verify_chain() is True

    # Simulate tampering
    audit._entries[0]["policy_decision"] = "tampered"
    assert audit.verify_chain() is False


def test_hitl_single_use_and_binding() -> None:
    q = HITLQueue(signing_key="test-secret-key")
    req = q.submit(
        tenant_id="acme",
        run_id="run_99",
        trace_id="trace_99999999",
        agent_id="coder",
        tool="mcp.git.push",
        arguments={"branch": "main"},
    )
    token = q.approve(req.request_id, approver_id="secops")
    # Wrong tenant fails
    assert q.verify_and_consume(token, tenant_id="evil", run_id="run_99", tool="mcp.git.push") is False
    # Correct binding succeeds once
    assert q.verify_and_consume(token, tenant_id="acme", run_id="run_99", tool="mcp.git.push") is True
    # Replay fails
    assert q.verify_and_consume(token, tenant_id="acme", run_id="run_99", tool="mcp.git.push") is False
