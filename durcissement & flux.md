## Section ajoutée — Architecture d'exécution & contrôle (v1.1)
- **Plan de contrôle vs Plan de données :**
  - *Control plane* : Orchestrateur + *Policy Gate* (OPA) + audit logs.
  - *Data plane* : workers agents sans accès direct au réseau sortant ni aux credentials cloud.
- **Validation des appels MCP :** Chaque appel `agent -> mcp_server -> tool` transporte un JWT/SVID court portant `agent_id`, `role`, `tenant_id`, `run_id`, `target_resource` et `risk_level`.
- **Anti-SSRF & egress :** `Cilium` / `NetworkPolicy` bloquant tout egress hors proxy explicite ; blocage `169.254.169.254` et plages RFC1918.
- **Mémoire / RAG :** Base vectorielle isolée par `tenant_id` + métadonnées de provenance (`trust_level: untrusted|verified`) ; filtrage avant injection dans le contexte.