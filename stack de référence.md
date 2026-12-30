## Section ajoutée — Contraintes & intégration stack (v1.1)
- **Orchestration :** Graphe d'états versionné (LangGraph) avec `recursion_limit`, *checkpointing* chiffré et reprise sans re-exécution d'effets de bord.
- **Outils :** Connecteurs MCP (Model Context Protocol) hébergés en interne, signés, avec schémas d'entrée/sortie stricts et désactivation des serveurs MCP tiers non approuvés.
- **Identité & secrets :** Identités cryptographiques par workload (SPIFFE/SPIRE) ; injection dynamique des secrets via Vault (baux courts, révocation automatique).
- **Déploiement :** Kubernetes durci (PSA *restricted*, *NetworkPolicies* par défaut *deny*, nœuds dédiés aux sandboxes gVisor/Kata).