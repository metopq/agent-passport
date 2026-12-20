"""agent-passport: Zero-Trust Non-Human Identity (NHI) control plane for AI agents."""
from agent_passport.crypto import (
    AuditLedger,
    canonical_hash,
    issue_delegated_passport,
    sign_passport,
    verify_passport_signature,
)
from agent_passport.policy import (
    detect_sod_conflicts,
    map_compliance_controls,
    score_blast_radius,
)
from agent_passport.registry import (
    audit_registry,
    cascade_revoke,
    export_mermaid_graph,
    issue_passport,
    registry_sha256,
    revoke_agent,
    rotate_expiry,
    to_markdown,
    to_sarif,
)

__version__ = "1.0.0"
