<p align="center">
  <img src="docs/assets/aegis-logo.png" alt="AegisMAS Logo" width="220" />
</p>

<h1 align="center">AegisMAS — Zero-Trust Multi-Agent AI Security Platform</h1>

<p align="center">
  <strong>Universal, Hardened, Production-Ready Multi-Agent Orchestration with OPA Policy Gate, HITL Cryptography, DLP, Anti-SSRF MCP &amp; Immutable Audit</strong>
</p>

<p align="center">
  <a href="https://github.com/Belalingbi/AegisMAS/actions"><img src="https://img.shields.io/badge/Security%20CI-OPA%20%2B%20Bandit%20%2B%20RedTeam-blue" alt="Security CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Zero--Trust-Default%20Deny-crimson" alt="Zero Trust" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-green" alt="License Apache 2.0" /></a>
</p>

---

## Why AegisMAS?

Autonomous Multi-Agent Systems (MAS) introduce critical attack surfaces: **indirect prompt injection**, **confused deputy privilege escalation**, **RAG memory poisoning**, **SSRF / Cloud IMDS (`169.254.169.254`) exfiltration**, and **runaway token/tool loops**.

**AegisMAS** solves this with a **Zero-Trust Control Plane vs. Data Plane** architecture:
- **Deterministic Policy Gate (OPA / Rego):** Every inter-agent delegation (`hop_count <= 1`) and MCP tool call is evaluated fail-closed before execution (`allow`, `deny`, `require_hitl`).
- **Cryptographic Human-in-the-Loop (HITL):** Critical actions (`mcp.git.push`, `mcp.deploy.prod`, `mcp.iam.update`, `mcp.db.write`) require single-use, HMAC-SHA256 signed, TTL-bound human approval tokens.
- **DLP & Prompt Injection Shield:** Automatic detection & redaction of secrets (AWS, GitHub, OpenAI, JWT, private keys), PII, and prompt-injection / tool-smuggling payloads.
- **Anti-SSRF & Sandboxed MCP Servers:** Blocks RFC1918, loopback, link-local, `169.254.169.254` IMDS, metadata hostnames, and path traversal.
- **Tenant-Isolated RAG:** Strict `tenant_id` Row-Level Security + `trust_level` (`verified` vs `untrusted`) + automatic quarantine of poisoned documents.
- **Tamper-Evident Immutable Audit Log:** SHA-256 hash-chained JSON audit trail (`prev_hash` -> `entry_hash`) + global/tenant/agent **Kill Switch** + token-bucket rate limiter.

---

## Architecture

```mermaid
flowchart LR
    U[User / SecOps] --> GW[Hardened FastAPI Gateway<br/>AuthN, Rate Limit, DLP, Kill Switch]
    GW --> ORCH[AegisMAS Orchestrator<br/>SPIFFE JWT, max_turns, trace_id]
    ORCH --> OPA[Policy Gate<br/>OPA Rego / Fail-Closed Mirror]
    OPA -->|require_hitl| HITL[HITL Queue<br/>HMAC-SHA256 Single-Use Token]
    OPA -->|allow| MCP[Signed Internal MCP Servers<br/>Anti-SSRF, Path Guard, Sandbox]
    MCP --> RAG[Tenant-Isolated RAG<br/>RLS + Quarantine]
    ORCH --> AUDIT[Immutable Audit Log<br/>SHA-256 Hash Chain]
```

---

## Quickstart (Local — Zero External Dependencies Required)

```bash
# 1. Clone the repository
git clone https://github.com/Belalingbi/AegisMAS.git
cd AegisMAS

# 2. Install in editable mode (or standard pip install)
pip install -e ".[dev]"

# 3. Run the live Zero-Trust & Cybersecurity demonstration
python -m aegismas.cli demo

# 4. Run the full test suite (Unit + Integration + Red-Team)
pytest -v

# 5. Start the hardened API Gateway
python -m aegismas.cli serve --host 127.0.0.1 --port 8000
```

### Docker Compose (with Open Policy Agent)

```bash
docker compose -f docker-compose.dev.yml up --build
```

---

## Repository Structure

```text
AegisMAS/
├── docs/                  # PRD, TRD, Architecture & Logo
├── policies/              # OPA Rego policies & unit tests (agent_authz.rego)
├── schemas/               # Strict JSON Schemas (envelope, mcp_call)
├── src/aegismas/
│   ├── api/               # Hardened FastAPI Gateway & security headers
│   ├── gateway/           # Audit hash-chain, DLP/Injection guard, Kill-Switch, SPIFFE JWT
│   ├── policy_client/     # Fail-closed OPA client & local Rego-aligned evaluator
│   ├── graph/             # Deterministic Zero-Trust Multi-Agent Orchestrator
│   ├── hitl/              # Signed single-use HITL approval queue
│   ├── memory/            # Tenant-isolated RAG with quarantine
│   ├── mcp_servers/       # Signed internal MCP tools with Anti-SSRF & Path Guard
│   └── cli.py             # Universal CLI (`aegismas demo`, `aegismas serve`)
├── infra/                 # Kubernetes PSA restricted + gVisor + NetworkPolicy, Vault, SPIFFE
├── tests/                 # unit/, integration/, redteam/
└── .github/workflows/     # Automated Security CI (pytest, Bandit SAST, OPA test)
```

---

## Security & Responsible Disclosure

See [SECURITY.md](SECURITY.md) for our vulnerability disclosure policy.

- **Author:** Belalingbi ([https://github.com/Belalingbi/](https://github.com/Belalingbi/))
- **Emails:** `belalingbi@gmail.com` · `belalingbi@europe.com` · `cyberanonymat@gmail.com`
- **License:** [Apache-2.0](LICENSE)
