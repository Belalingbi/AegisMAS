# PRD — Système Multi-Agent IA Sécurisé (MAS)

- **Version :** 1.0
- **Statut :** Brouillon de référence
- **Périmètre :** Orchestration multi-agent avec contrôle d'accès, isolation d'exécution, traçabilité et validation humaine (HITL).

## 1. Objectif produit
Fournir une plateforme multi-agent capable de décomposer et d'exécuter des tâches complexes (recherche, planification, génération de code, audit) tout en limitant l'impact des compromissions, des injections de prompt et des dérives autonomes.

## 2. Personas et cas d'usage
- **Utilisateur final :** Soumet une tâche, consulte l'avancement, valide les actions sensibles.
- **Administrateur sécurité (SecOps) :** Définit les politiques RBAC/ABAC, consulte les journaux d'audit, révoque des agents ou des outils.
- **Développeur plateforme :** Maintient les schémas d'agents, les connecteurs d'outils et les tests de régression sécurité.

## 3. Rôles des agents (principe du moindre privilège)
| Agent | Responsabilité | Accès outils (par défaut) | Niveau de risque |
| :--- | :--- | :--- | :--- |
| **Orchestrateur** | Routage, découpage, agrégation | Lecture métadonnées uniquement | Moyen |
| **Chercheur** | Collecte documentaire / RAG | Lecture sources filtrées (pas d'écriture/réseau libre) | Faible–Moyen |
| **Exécuteur / Codeur** | Génération de patchs / scripts | Sandbox éphémère isolé | Élevé |
| **Auditeur / Critique** | Vérification qualité, détection d'injections | Lecture seule (aucun appel externe) | Faible |
| **Gardien (Policy Gate)** | Validation politiques & HITL | Décisionnel (allow / deny / escalate) | Critique |

## 4. Exigences fonctionnelles
- **FR-01 — Décomposition & routage :** L'orchestrateur assigne des sous-tâches typées avec un budget (tokens, temps, appels d'outils).
- **FR-02 — Mémoire cloisonnée :** Séparation stricte entre mémoire de session, mémoire utilisateur et base de connaissances partagée.
- **FR-03 — Validation humaine (HITL) :** Toute action irréversible (suppression, envoi externe, déploiement, modification IAM) exige une approbation explicite.
- **FR-04 — Traçabilité bout-en-bout :** Chaque message inter-agent porte un `trace_id`, l'identité de l'émetteur, le périmètre et la décision du gardien.

## 5. Exigences de sécurité & résilience produit
- **SEC-01 — Résistance aux injections indirectes :** Les contenus externes (web, fichiers, tickets) sont traités comme non fiables et jamais interprétés comme des directives système.
- **SEC-02 — Exfiltration maîtrisée :** Blocage par défaut de l'envoi de données sensibles (PII, secrets, code propriétaire) vers des destinations non autorisées.
- **SEC-03 — Dégradation gracieuse :** En cas de suspicion d'attaque ou de boucle d'agents, arrêt propre de la tâche (*circuit breaker*) et notification utilisateur.

## 6. Critères de succès (KPIs)
- **0** exécution d'action critique sans validation HITL ou signature de politique.
- **100 %** des traces d'exécution corrélées par `trace_id` et conservées selon la rétention légale.
- **< 1 %** de faux positifs bloquants sur les workflows nominaux après calibration.
- Taux de réussite sur suite *red-team* (prompt injection, confused deputy, escalade de privilèges) conforme au seuil d'acceptation.

## 7. Hors périmètre (v1)
- Auto-modification autonome des prompts système en production sans revue Git.
- Apprentissage continu sur les conversations utilisateurs sans anonymisation et validation.