# Architecture

`agent-passport` models every autonomous AI agent as a **verifiable Non-Human Identity (NHI)** rather than an anonymous script borrowing a human employee's API key.

## 1. Cryptographic Passport (`agent_passport.crypto`)
- **Canonical SHA-256 Digest**: deterministic JSON serialization (keys sorted, whitespace stripped, `signature` excluded).
- **HMAC-SHA256 Signing**: binds identity, scopes, owner, expiry, and budget ceiling. Any 1-byte mutation fails verification.
- **Delegation Attenuation**: `issue_delegated_passport()` enforces `child_scopes ⊆ parent_scopes` and `child_budget <= parent_budget`, linking each hop via `parent_sha256`.

## 2. Tamper-Evident Audit Ledger (`AuditLedger`)
- Append-only hash chain anchored at `GENESIS_HASH` (`0 * 64`).
- Every lifecycle action (`ISSUE_PASSPORT`, `ROTATE_EXPIRY`, `REVOKE_AGENT`) hashes the event body plus `prev_hash`.
- `verify_chain()` pinpoints the exact index of any altered or deleted log record.

## 3. Zero-Trust Policy & Compliance Engine (`agent_passport.policy`)
- **0–100 Blast-Radius Scorer**: combines scope breadth, privileged permissions, credential inheritance, unrestricted egress, missing human-in-the-loop, and missing expiry.
- **Separation of Duties (SoD)**: catches toxic scope combinations (e.g., `invoices:create` + `payments:approve`, `code:write` + `code:deploy`, `secrets:read` + `egress:unrestricted`).
- **Control Mapping**: automatically attaches **SOC 2**, **ISO 27001**, **OWASP Agentic ASI**, **NIST AI RMF**, and **EU AI Act Art. 14** control IDs to every finding.

## 4. Cascade Revocation (`cascade_revoke`)
- Revoking a compromised parent agent traverses the delegation graph and revokes every downstream child agent in one call.
