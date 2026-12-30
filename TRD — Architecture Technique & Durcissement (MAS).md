# TRD — Architecture Technique & Durcissement (MAS)

- **Version :** 1.0
- **Modèle de confiance :** Zero Trust inter-agents et Zero Trust outil-données.

## 1. Architecture cible
- **API Gateway / AuthN & AuthZ :** OIDC/OAuth2 + mTLS entre services ; jetons d'agent courts (TTL court, *scoped* par tâche).
- **Bus de messages typé :** Schémas stricts (JSON Schema / Protobuf) rejetant tout champ inattendu ou instruction embarquée.
- **Moteur d'orchestration :** Graphe d'états déterministe (limitation de profondeur, *max_turns*, timeouts).
- **Couche Policy / Guardrails :** Évaluation déterministe (OPA / Rego ou moteur de règles) + classifieurs d'entrée/sortie.
- **Sandbox d'exécution :** MicroVM ou conteneur éphémère (seccomp, cap-drop ALL, read-only rootfs, pas d'accès metadata cloud `169.254.169.254`).

## 2. Modèle de menaces & contre-mesures (ATT&CK / LLM-MAS)
| Menace | Vecteur | Mitigation technique |
| :--- | :--- | :--- |
| **Prompt Injection (directe / indirecte)** | Documents RAG, pages web, sorties d'outils | Délimitation stricte des données, détection/quarantaine, séparation *control plane* / *data plane* |
| **Confused Deputy / Escalade** | Un agent exploite les droits d'un autre | Jetons délégués non transitifs, validation de l'intention au niveau du *Policy Gate* |
| **Empoisonnement mémoire / RAG** | Ingestion non signée, écriture mémoire non filtrée | Signature/provenance des sources, ACL par tenant, validation avant promotion en mémoire longue |
| **Exfiltration de données** | Sorties outils, URLs dynamiques, canaux latéraux | Egress allowlist, DLP/DLP-LLM sur sorties, masquage de secrets avant contexte |
| **Déni de service / Boucles** | Cycles infinis entre agents, *token flooding* | Quotas par agent/utilisateur, *circuit breakers*, plafonds financiers par run |
| **Supply Chain** | Modèles, dépendances, plugins MCP/outils | *Pinning* des digests, vérification SBOM, signature des artefacts, registre privé |

## 3. Durcissement (Hardening) opérationnel
### 3.1 Identités, secrets & réseau
- Aucun secret en clair dans les prompts ou variables d'environnement d'agent ; injection via coffre (Vault / KMS) au moment de l'appel outil.
- Segmentation réseau (VLAN/VPC, *NetworkPolicies*), egress bloqué par défaut sauf domaines explicitement autorisés.
- Désactivation des accès IMDSv1 et blocage des plages privées/RFC1918 depuis les workers (anti-SSRF).

### 3.2 Isolation runtime & modèles
- *Pinning* de version de modèle et de hash de prompt système ; revue PR obligatoire pour tout changement.
- Filtrage des sorties d'outils (taille max, types MIME, scan anti-malware si fichiers).
- Séparation des environnements (Dev / Staging / Prod) avec jeux de données synthétiques pour les tests.

### 3.3 Observabilité, audit & réponse aux incidents
- Logs structurés (JSON) : `timestamp`, `tenant_id`, `run_id`, `agent_id`, `tool_name`, `policy_decision`, `hash_input`, `hash_output`.
- Immutabilité des journaux d'audit (stockage WORM / SIEM).
- *Kill switch* global et par agent (révocation immédiate des tokens et mise en pause du bus).

## 4. Exigences non fonctionnelles (SLOs)
- **Disponibilité :** 99,9 % sur le plan de contrôle et le *Policy Gate*.
- **Latence overhead sécurité :** `< 150 ms` p95 pour les contrôles déterministes hors inférence.
- **Rétention audit :** Configurable (ex. 90 jours chaud, 1 an archivé) avec chiffrement KMS.

## 5. Plan de validation sécurité (CI/CD)
1. **SAST / SCA / Secrets scan** sur le code, les manifests et les définitions d'outils.
2. **Tests de contrat** sur les schémas inter-agents.
3. **Campagne Red-Team automatisée** (injections, SSRF, contournement HITL, épuisement de budget) bloquante avant mise en prod.
4. **Chaos / GameDay** : simulation de panne d'un agent, empoisonnement RAG et déclenchement du *kill switch*.