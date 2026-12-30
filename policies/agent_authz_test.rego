package mas.authz_test

import data.mas.authz
import future.keywords.if

# 1. Orchestrator -> Researcher allowed when context is valid
test_orchestrator_delegate_researcher_allowed if {
    res := authz.decision with input as {
        "action_type": "delegate",
        "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/orchestrator",
        "tenant_id": "acme-prod",
        "run_id": "run_001",
        "source_agent": "orchestrator",
        "target_agent": "researcher",
        "hop_count": 1,
        "vault_lease_valid": true,
        "data_classification": "internal",
        "payload_flags": [],
    }
    res.allow == true
    res.require_hitl == false
    res.reason == "agent_link_allowed"
}

# 2. Transitive delegation (confused deputy, hop_count > 1) denied
test_confused_deputy_hop_count_denied if {
    res := authz.decision with input as {
        "action_type": "delegate",
        "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/orchestrator",
        "tenant_id": "acme-prod",
        "run_id": "run_002",
        "source_agent": "orchestrator",
        "target_agent": "coder",
        "hop_count": 2,
        "vault_lease_valid": true,
        "data_classification": "internal",
        "payload_flags": [],
    }
    res.allow == false
    res.reason == "default_deny"
}

# 3. Prompt injection flag blocks delegation
test_prompt_injection_blocks_delegation if {
    res := authz.decision with input as {
        "action_type": "delegate",
        "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/orchestrator",
        "tenant_id": "acme-prod",
        "run_id": "run_003",
        "source_agent": "orchestrator",
        "target_agent": "coder",
        "hop_count": 1,
        "vault_lease_valid": true,
        "data_classification": "internal",
        "payload_flags": ["prompt_injection_suspected"],
    }
    res.allow == false
}

# 4. Critical tool requires HITL
test_hitl_required_for_git_push if {
    res := authz.decision with input as {
        "action_type": "tool_call",
        "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/coder",
        "tenant_id": "acme-prod",
        "run_id": "run_004",
        "source_agent": "coder",
        "tool": "mcp.git.push",
        "hop_count": 1,
        "vault_lease_valid": true,
        "data_classification": "internal",
        "egress_external": false,
        "payload_flags": [],
    }
    res.allow == false
    res.require_hitl == true
    res.reason == "hitl_required"
}

# 5. Confidential data exfiltration blocked
test_confidential_egress_blocked if {
    res := authz.decision with input as {
        "action_type": "tool_call",
        "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/coder",
        "tenant_id": "acme-prod",
        "run_id": "run_005",
        "source_agent": "coder",
        "tool": "mcp.sandbox.exec",
        "hop_count": 1,
        "vault_lease_valid": true,
        "data_classification": "confidential",
        "egress_external": true,
        "payload_flags": [],
    }
    res.allow == false
}

# 6. Invalid Vault lease denied
test_invalid_vault_lease_denied if {
    res := authz.decision with input as {
        "action_type": "tool_call",
        "spiffe_id": "spiffe://aegismas.local/ns/prod/sa/researcher",
        "tenant_id": "acme-prod",
        "run_id": "run_006",
        "source_agent": "researcher",
        "tool": "mcp.rag.search",
        "hop_count": 1,
        "vault_lease_valid": false,
        "data_classification": "internal",
        "egress_external": false,
        "payload_flags": [],
    }
    res.allow == false
}
