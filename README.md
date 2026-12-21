# agent-passport

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#installation)
[![MCP Server](https://img.shields.io/badge/MCP-stdio%20server-purple.svg)](#built-in-mcp-server)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions-marketplace)

**Institutional Zero-Trust Non-Human Identity (NHI) Control Plane for Autonomous AI Agent Fleets.**

`agent-passport` provides cryptographic passport issuance, monotonic delegation attenuation, tamper-evident hash-chained audit logging, Separation of Duties (SoD) toxic-pair detection, blast-radius scoring, cascade revocation, and multi-framework compliance mapping—in **zero external dependencies** and sub-millisecond local execution.

---

## Executive Summary & Market Context

Autonomous AI agents operate with API keys, payment credentials, CRM write access, and unrestricted outbound networking. Yet identity infrastructure built for human SSO fails machine-speed fleets:

- **12% identity hygiene:** Only **12%** of surveyed enterprises assign every AI agent its own scoped identity, while **15%** still inherit creator credentials ([Klique 2026–2027 State of Enterprise AI Survey](https://klique.ai/the-control-gap-2026-2027/)).
- **109:1 machine-to-human ratio:** Enterprises operate roughly **109 machine identities per human identity**, of which **79 are AI agents**; **49.8%** reported an unauthorized agent action within 12 months ([AccuKnox / McKinsey / Gartner, Dec 2026](https://accuknox.com/blog/enterprise-ai-strategy-2027)).
- **Costly reversals:** **82%** of leaders report agents taking consequential actions, **79.4%** required manual reversal, and **93.2%** of those reversals were moderately or very costly ([Kore.ai Agent Productivity Index, Nov 2026](https://www.kore.ai/blog/ai-agent-governance-gap-research)).
- **76% of enterprise tokens:** Agentic products generated **76%** of enterprise output tokens in November 2026, up from **3%** one year earlier ([OpenAI, Dec 2026](https://openai.com/index/enterprise-ai-in-2027/)).

`agent-passport` fills the missing **control-plane layer** between identity providers (Okta/Entra/IAM) and runtime agent frameworks (LangGraph, CrewAI, AutoGen, MCP).

---

## Reference Control-Plane Architecture

```mermaid
flowchart LR
    Issuer["Root Fleet Issuer\n(HMAC-SHA256 Secret)"] --> Parent["Parent Agent Passport\n(Scopes + Daily Budget + TTL)"]
    Parent -->|"Monotonic Attenuation"| Child["Delegated Child Passport\n(Subset Scopes, <= Budget)"]
    Parent --> Ledger["Append-Only AuditLedger\n(SHA-256 Hash Chain)"]
    Child --> Ledger
    Parent --> Engine["Policy & Risk Engine\n(SoD + Blast Radius 0-100)"]
    Child --> Engine
    Engine --> Controls["Compliance Crosswalk\n(SOC 2 / ISO / OWASP / NIST / EU AI Act)"]
    Engine --> Exports["Outputs\n(SARIF 2.1.0 / Markdown / JSON / Mermaid)"]
    Engine --> MCP["Stdio MCP Server\n(agent-passport-mcp)"]
```

---

## Formal Mathematical Model & Security Invariants

### 1. Canonical Passport Integrity (`HMAC-SHA256`)

Every passport payload $P$ is canonicalized deterministically (UTF-8 JSON, sorted keys, compact separators, signature field stripped) to $C(P)$. Its digest and MAC are:

$$h(P) = \text{SHA-256}(C(P))$$

$$\sigma(P, k) = \text{HMAC-SHA256}(k, C(P))$$

Verification uses constant-time comparison (`hmac.compare_digest`). Any modification to `agent_id`, `owner`, `scopes`, `max_daily_usd`, `expires_at`, or `parent_id` invalidates $\sigma(P, k)$.

### 2. Monotonic Delegation Attenuation Lattice

When parent passport $P_p$ delegates authority to child passport $P_c$ via `issue_delegated_passport`, four invariants must hold simultaneously:

1. **Scope Containment:** $\mathcal{S}_c \subseteq \mathcal{S}_p$ (unless $\mathcal{S}_p$ contains wildcard `*`, which itself is flagged as critical risk).
2. **Budget Ceiling:** $B_c \le B_p$ where $B$ is `max_daily_usd`.
3. **Temporal Bound:** $T^{\text{exp}}_c \le T^{\text{exp}}_p$ (child cannot outlive parent).
4. **Lineage Binding:** `parent_id` references $P_p$'s ID and `depth` increments strictly.

Any violation raises a hard error at issuance time—preventing privilege escalation across multi-hop agent graphs.

### 3. Tamper-Evident Audit Ledger (`SHA-256` Hash Chain)

`AuditLedger` maintains an ordered sequence of events $E_0, E_1, \dots, E_n$:

$$H_0 = \text{SHA-256}(\text{"GENESIS"})$$

$$H_i = \text{SHA-256}(H_{i-1} \parallel C(E_i))$$

Deleting, reordering, or mutating any historical record breaks $H_i$ for all $j \ge i$, making post-incident tampering detectable offline.

### 4. Blast-Radius Risk Scoring Model ($0$–$100$)

`score_blast_radius(scopes)` maps granted permissions onto a bounded severity scale $[0, 100]$:

- Wildcard permissions (`*`) or broad admin grants drive immediate critical elevation (`100/100`).
- Sensitive capabilities (`secrets:read`, `payments:approve`, `egress:unrestricted`, `iam:write`, etc.) accumulate weighted risk contributions clamped to $[0, 100]$.
- Read-only, domain-scoped capabilities maintain low baseline blast radius.

### 5. Fleet Posture Score & Cascade Revocation

Fleet auditing evaluates each agent against:
- Missing named human owner (`EU AI Act Art. 14`, `SOC 2 CC6.1`)
- Inherited/shared human credentials (`SOC 2 CC6.1`, `ISO 27001 A.9.4`)
- Expired passport TTL (`SOC 2 CC6.2`, `OWASP ASI-03`)
- Missing `max_daily_usd` FinOps ceiling (`FinOps-Control-01`)
- Toxic Separation of Duties (SoD) scope pairs (`SOC 2 CC6.3`, `ISO 27001 A.6.1.2`)
- Critical blast-radius grants (`OWASP ASI-02`, `EU AI Act Art. 9`)

`cascade_revoke(registry, agent_id, reason)` performs a graph traversal over `parent_id` edges so revoking a compromised orchestrator immediately revokes every delegated descendant in one atomic pass.

---

## Built-In Separation of Duties (SoD) Toxic Pairs

| Toxic Pair | Risk Category | Real-World Failure Mode | Mapped Controls |
| :--- | :--- | :--- | :--- |
| `invoices:create` + `payments:approve` | Fraud / Disbursement | Self-approved fraudulent payouts | `SOC2-CC6.3`, `ISO27001-A.6.1.2` |
| `secrets:read` + `egress:unrestricted` | Data Exfiltration | Outbound theft of keys/tokens | `SOC2-CC6.3`, `ISO27001-A.6.1.2` |
| Broad wildcard `*` | Privilege Escalation | Unrestricted lateral movement | `SOC2-CC6.3`, `OWASP-ASI-02`, `EU-AI-Act-Art.9` |

---

## Installation

```bash
git clone https://github.com/metopq/agent-passport.git
cd agent-passport
pip install -e .
```

Requires **Python 3.10+**. Zero third-party dependencies.

---

## Complete CLI Reference

| Command | Purpose | Exit Code |
| :--- | :--- | :--- |
| `agent-passport audit <registry.json> [--secret K] [--format markdown\|json\|sarif]` | Full fleet compliance, SoD, signature, and blast-radius audit | `0` compliant, `1` violations found |
| `agent-passport graph <registry.json>` | Emit a Mermaid `flowchart LR` delegation topology | `0` |
| `agent-passport cascade-revoke <registry.json> --agent-id ID [--reason R]` | Revoke target agent and all delegated descendants | `0` |
| `agent-passport sign-fleet <registry.json> --secret K` | HMAC-SHA256 sign every passport in a fleet manifest | `0` |
| `agent-passport-mcp` | Start the zero-dependency stdio MCP server | stdio loop |

### Verified Demo Output (`examples/enterprise_fleet.json`)

```text
### Agent Passport Fleet Audit: NON-COMPLIANT
- Posture Score: 0.0/100 | Avg Blast Radius: 40.0/100
- Active: 4 | Revoked: 1 | Registry Hash: 735079725ba107db
```

Findings caught automatically on the sample 5-agent fleet:
- `ap-auto-payer`: **CRITICAL** `sod_conflict` (`invoices:create` + `payments:approve`).
- `legacy-crm-sync`: **CRITICAL** `shared_human_creds`, **CRITICAL** `expired_passport` (expired `339` days ago), **CRITICAL** two `sod_conflict` pairs, **HIGH** `missing_owner`, **HIGH** `critical_blast_radius` (`100/100`), **WARNING** `missing_budget_cap`.

---

## Python SDK Reference

### Modules & Public API

- `agent_passport.crypto`:
  - `canonical_hash(passport) -> str`
  - `sign_passport(passport, secret) -> dict`
  - `verify_passport_signature(passport, secret) -> bool`
  - `issue_delegated_passport(parent, child_id, scopes, max_daily_usd, expires_at, secret=None) -> dict`
  - `AuditLedger` (append-only SHA-256 hash chain with integrity verification)
- `agent_passport.policy`:
  - `score_blast_radius(scopes) -> dict`
  - `detect_sod_conflicts(scopes) -> list[dict]`
  - `map_compliance_controls(rule_id) -> list[str]`
- `agent_passport.registry`:
  - `registry_sha256(registry) -> str`
  - `issue_passport(...) -> dict`
  - `revoke_agent(registry, agent_id, reason) -> dict`
  - `cascade_revoke(registry, agent_id, reason) -> dict`
  - `rotate_expiry(registry, agent_id, new_expires_at) -> dict`
  - `audit_registry(registry, secret=None) -> dict`
  - `export_mermaid_graph(registry) -> str`
  - `to_sarif(report, artifact_uri) -> str`
  - `to_markdown(report) -> str`
- `agent_passport.mcp_server`:
  - `handle_request(req) -> dict`
  - `main()` (stdio JSON-RPC server)

### Quick Example

```python
from agent_passport.crypto import AuditLedger, sign_passport, verify_passport_signature, issue_delegated_passport
from agent_passport.policy import detect_sod_conflicts, score_blast_radius

parent = sign_passport({
    "agent_id": "finance-orchestrator",
    "owner": "treasury-lead@corp.example",
    "scopes": ["invoices:read", "invoices:create"],
    "max_daily_usd": 250.0,
    "expires_at": "2027-06-30",
}, secret="replace-with-kms-secret")

assert verify_passport_signature(parent, "replace-with-kms-secret")

child = issue_delegated_passport(
    parent=parent,
    child_id="invoice-reader-bot",
    scopes=["invoices:read"],
    max_daily_usd=25.0,
    expires_at="2027-03-31",
    secret="replace-with-kms-secret",
)

print(score_blast_radius(child["scopes"]))
print(detect_sod_conflicts(child["scopes"]))

ledger = AuditLedger()
ledger.append("ISSUE_CHILD", child["agent_id"], {"parent": parent["agent_id"]})
assert ledger.verify()
```

---

## Built-In MCP Server

Run `agent-passport-mcp` as a stdio tool server inside any MCP-compatible IDE or agent host:

```json
{
  "mcpServers": {
    "agent-passport": {
      "command": "agent-passport-mcp",
      "args": []
    }
  }
}
```

Agents can inspect `score_blast_radius` and `detect_sod_conflicts` before requesting elevated credentials or delegating sub-tasks.

---

## GitHub Actions Marketplace

Use directly in CI/CD to block pull requests that introduce expired, unowned, or over-privileged agents:

```yaml
name: Agent Identity Gate
on: [pull_request, push]

jobs:
  nhi-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: metopq/agent-passport@v1.0.0
        with:
          registry: examples/enterprise_fleet.json
          format: sarif
          secret: ${{ secrets.AGENT_PASSPORT_HMAC_SECRET }}
```

For GitHub Code Scanning integration, write SARIF output to `agent-passport.sarif` and upload with `github/codeql-action/upload-sarif@v3`.

---

## Regulatory & Compliance Crosswalk

| Rule ID | Severity | SOC 2 Type II | ISO/IEC 27001:2022 | OWASP ASI | NIST AI RMF 1.0 | EU AI Act |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `sod_conflict` | `CRITICAL` | `CC6.3` | `A.6.1.2` | — | — | — |
| `shared_human_creds` | `CRITICAL` | `CC6.1` | `A.9.4` | — | `GV1` | — |
| `expired_passport` | `CRITICAL` | `CC6.2` | `A.9.2` | `ASI-03` | — | — |
| `missing_owner` | `HIGH` | `CC6.1` | — | — | `GV2` | `Art. 14` |
| `critical_blast_radius` | `HIGH` | `CC6.3` | — | `ASI-02` | — | `Art. 9` |
| `missing_budget_cap` | `WARNING` | — | — | — | — | — (`FinOps-Control-01`) |

---

## Threat Model & Non-Goals

- **In Scope:** Offline/CI verification of declared agent manifests, HMAC-SHA256 integrity, delegation attenuation enforcement, hash-chained audit logs, static SoD and blast-radius analysis, cascade revocation.
- **Out of Scope (pair with complementary tools):** Runtime HTTP egress proxying, secret vault KMS rotation, network-level mTLS termination, prompt-injection filtering.
- **Part of the 5-Repo Enterprise AI Governance Suite:** Pair with [`a2a-guard`](https://github.com/metopq/a2a-guard), [`shadow-ai-scan`](https://github.com/metopq/shadow-ai-scan), [`cost-per-outcome`](https://github.com/metopq/cost-per-outcome), and [`eval-gate`](https://github.com/metopq/eval-gate).

---

## Security & Disclosure

Report vulnerabilities via GitHub Security Advisories or see [SECURITY.md](SECURITY.md). Never commit real HMAC secrets or production tokens to registry JSON files.

## License

MIT © 2026 Rashid ([metopq](https://github.com/metopq)).
