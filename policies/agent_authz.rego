package mas.authz

import future.keywords.if
import future.keywords.in

default decision := {"allow": false, "require_hitl": false, "reason": "default_deny"}

# Délégations autorisées dans le graphe LangGraph
allowed_targets := {
    "orchestrator": {"researcher", "coder", "auditor", "policy_gate"},
    "researcher": {"auditor"},
    "coder": {"auditor"},
    "auditor": {"orchestrator"},
    "policy_gate": {"orchestrator"},
}

# Connecteurs MCP internes autorisés par rôle
allowed_mcp_tools := {
    "orchestrator": set(),
    "researcher": {"mcp.rag.search", "mcp.docs.read"},
    "coder": {"mcp.sandbox.exec", "mcp.git.diff"},
    "auditor": {"mcp.static_scan.run", "mcp.policy.explain"},
    "policy_gate": set(),
}

# Actions exigeant une validation humaine (HITL)
hitl_tools := {"mcp.git.push", "mcp.deploy.prod", "mcp.iam.update", "mcp.db.write"}

valid_workload_context if {
    input.spiffe_id != ""
    input.tenant_id != ""
    input.run_id != ""
    input.hop_count <= 1
    input.vault_lease_valid == true
    input.data_classification in {"public", "internal", "confidential"}
}

# 1. Délégation inter-agents
decision := {"allow": true, "require_hitl": false, "reason": "agent_link_allowed"} if {
    input.action_type == "delegate"
    valid_workload_context
    input.target_agent in allowed_targets[input.source_agent]
    not ("prompt_injection_suspected" in input.payload_flags)
}

# 2. Escalade HITL obligatoire sur outils critiques
decision := {"allow": false, "require_hitl": true, "reason": "hitl_required"} if {
    input.action_type == "tool_call"
    valid_workload_context
    input.tool in hitl_tools
}

# 3. Appel MCP nominal avec garde-fou anti-exfiltration
decision := {"allow": true, "require_hitl": false, "reason": "mcp_tool_allowed"} if {
    input.action_type == "tool_call"
    valid_workload_context
    input.tool in allowed_mcp_tools[input.source_agent]
    not (input.data_classification == "confidential" and input.egress_external == true)
}