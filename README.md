# agent-passport v1.0.0

**Zero-Trust Non-Human Identity (NHI) Control Plane for AI Agents.**
Cryptographic passports, attenuated delegation chains, Separation of Duties (SoD) conflict detection, cascade revocation, tamper-evident hash-chained audit ledgers, SARIF 2.1.0, Mermaid graphs, and a built-in MCP server — **zero dependencies, pure Python.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)
[![MCP Ready](https://img.shields.io/badge/MCP-Server%20Included-purple.svg)](agent_passport/mcp_server.py)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](agent_passport/registry.py)

---

## Why `agent-passport` Exists

Enterprises now run dozens of autonomous agents per human employee, yet most teams still let agents inherit employee API keys with no expiry, no owner, and no kill switch. `agent-passport` gives every AI agent a **verifiable, least-privilege passport** before it touches production.

## Core Capabilities

| Capability | What It Does |
| :--- | :--- |
| **Cryptographic Passports** | Canonical SHA-256 digest + HMAC-SHA256 signing & tamper detection |
| **Delegated Attenuation** | Child agents can *only* receive a subset of parent scopes and `<=` parent daily budget |
| **Cascade Revocation** | Revoke one compromised parent agent and kill every downstream sub-agent in one call |
| **Separation of Duties (SoD)** | Blocks toxic pairs (`invoices:create` + `payments:approve`, `code:write` + `code:deploy`) |
| **Tamper-Evident Audit Ledger** | Append-only SHA-256 hash chain (`verify_chain()` pinpoints any altered record) |
| **Compliance Mapping** | Tags findings with SOC 2, ISO 27001, OWASP Agentic ASI, NIST AI RMF & EU AI Act Art. 14 |
| **Exports & Runtime** | Markdown scorecard, Mermaid delegation graph, SARIF 2.1.0, GitHub Action & stdio MCP server |

## Quickstart

```bash
pip install -e .

# Audit the included 5-agent enterprise demo fleet
agent-passport audit examples/enterprise_fleet.json --format markdown

# Export SARIF 2.1.0 for GitHub Code Scanning
agent-passport audit examples/enterprise_fleet.json --format sarif > passport.sarif

# Render a Mermaid delegation graph
agent-passport graph examples/enterprise_fleet.json

# Cascade-revoke a compromised agent and all children
agent-passport cascade-revoke examples/enterprise_fleet.json --agent-id finance-orchestrator

# Sign every passport in a fleet manifest
agent-passport sign-fleet examples/enterprise_fleet.json --secret "$PASSPORT_SECRET"
```

## Python API Example

```python
from agent_passport import AuditLedger, issue_passport, issue_delegated_passport, cascade_revoke

ledger = AuditLedger()
registry = {"agents": []}

parent = issue_passport(registry, "finance-orch", "rashid", ["invoices:read"], "2027-08-01", max_daily_usd=100, secret="k", ledger=ledger)
child = issue_delegated_passport(parent, "reader-bot", ["invoices:read"], "2027-06-01", max_daily_usd=20, secret="k")
registry["agents"].append(child)

# Revokes both finance-orch and reader-bot, recording both in the hash-chained ledger
cascade_revoke(registry, "finance-orch", ledger=ledger)
print(ledger.verify_chain())  # (True, None)
```

## Built-In MCP Server

```json
{
  "mcpServers": {
    "agent-passport": {
      "command": "python3",
      "args": ["-m", "agent_passport.mcp_server"]
    }
  }
}
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design deep dive.

## License

MIT License — © 2026 Rashid (`metopq`).
