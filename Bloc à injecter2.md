## Cartographie de durcissement par composant (v1.2)
- **LangGraph -> OPA Policy Gate :** Chaque transition d'outil ou délégation appelle OPA avant exécution (`allow`, `deny`, `require_hitl`).
- **SPIFFE/SPIRE + Vault :** Les workers agents ne reçoivent pas de clés statiques ; Vault émet des credentials *scoped* au `run_id` et au `tool`.
- **gVisor/Kata + Cilium :** Blocage egress par défaut, rejet RFC1918 et `169.254.169.254` (anti-SSRF/IMDS), système de fichiers racine en lecture seule.
- **Gateway LLM + RAG :** Filtrage d'entrée/sortie, étiquetage `trust_level: untrusted|verified` sur chaque document indexé, *kill switch* par `tenant_id` ou `agent_id`.