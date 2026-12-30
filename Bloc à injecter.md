## Stack officielle (v1.2 — Décision architecture)
- **Orchestration :** LangGraph (graphe versionné, `recursion_limit`, checkpoints chiffrés).
- **Outils :** Serveurs MCP internes signés (aucun MCP tiers non audité).
- **Runtime :** Kubernetes (PSA `restricted`) avec sandboxes gVisor/Kata pour les agents exécuteurs.
- **LLM :** Passerelle AI Gateway interne avec *zero data retention* (ZDR) et *pinning* des digests/versions.
- **Mémoire / RAG :** PostgreSQL + `pgvector` (RLS par `tenant_id`) ou Qdrant isolé par tenant.
- **Identité & secrets :** SPIFFE/SPIRE (SVID courts) + Vault (baux dynamiques, rotation auto).