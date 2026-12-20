"""Zero-trust blast-radius scoring, Separation of Duties (SoD), and compliance mapping."""
from __future__ import annotations
from typing import Any, Mapping, Sequence

HIGH_PRIV_SCOPES = {
    "*", "admin", "db:write", "db:drop", "secrets:read",
    "payments:send", "payments:approve", "iam:manage", "code:deploy", "prod:ssh",
}

# Toxic Separation-of-Duties (SoD) scope combinations
SOD_CONFLICTS: list[tuple[str, str, str]] = [
    ("invoices:create", "payments:approve", "Same agent can create an invoice and approve payment (fraud risk)."),
    ("code:write", "code:deploy", "Same agent can author code and push directly to production without peer review."),
    ("iam:create", "iam:approve", "Self-escalation risk: agent can create and approve its own privileges."),
    ("secrets:read", "egress:unrestricted", "Exfiltration risk: agent can read secrets and send outbound HTTP anywhere."),
]

CONTROL_MAP: dict[str, list[str]] = {
    "expired_passport": ["SOC2-CC6.2", "ISO27001-A.9.2", "OWASP-ASI-03"],
    "shared_human_creds": ["SOC2-CC6.1", "ISO27001-A.9.4", "NIST-AI-RMF-GV1"],
    "missing_owner": ["SOC2-CC6.1", "EU-AI-Act-Art.14", "NIST-AI-RMF-GV2"],
    "missing_expiry": ["SOC2-CC6.2", "ISO27001-A.9.2"],
    "sod_conflict": ["SOC2-CC6.3", "ISO27001-A.6.1.2"],
    "critical_blast_radius": ["SOC2-CC6.3", "OWASP-ASI-02", "EU-AI-Act-Art.9"],
    "invalid_signature": ["SOC2-CC6.6", "OWASP-ASI-07"],
    "excessive_delegation_depth": ["OWASP-ASI-03", "EU-AI-Act-Art.14"],
    "missing_budget_cap": ["FinOps-Control-01"],
}


def score_blast_radius(
    scopes: Sequence[str],
    *,
    inherits_human_creds: bool = False,
    unrestricted_egress: bool = False,
    missing_hitl: bool = False,
    missing_expiry: bool = False,
) -> dict[str, Any]:
    s_set = {s.lower() for s in scopes}
    hits = sorted(s_set & HIGH_PRIV_SCOPES)
    score = len(s_set) * 6 + len(hits) * 20
    if inherits_human_creds:
        score += 30
    if unrestricted_egress:
        score += 15
    if missing_hitl:
        score += 10
    if missing_expiry:
        score += 10
    score = min(100, score)
    tier = "CRITICAL" if score >= 70 else "HIGH" if score >= 45 else "MEDIUM" if score >= 20 else "LOW"
    return {
        "score": score,
        "tier": tier,
        "high_priv_scopes": hits,
        "factors": {
            "inherits_human_creds": inherits_human_creds,
            "unrestricted_egress": unrestricted_egress,
            "missing_hitl": missing_hitl,
            "missing_expiry": missing_expiry,
        },
    }


def detect_sod_conflicts(scopes: Sequence[str]) -> list[dict[str, Any]]:
    s_set = {s.lower() for s in scopes}
    conflicts: list[dict[str, Any]] = []
    for a, b, reason in SOD_CONFLICTS:
        if (a in s_set and b in s_set) or ("*" in s_set and a == "invoices:create"):
            conflicts.append({"pair": [a, b], "reason": reason})
    return conflicts


def map_compliance_controls(rule_id: str) -> list[str]:
    return list(CONTROL_MAP.get(rule_id, ["SOC2-CC6.1"]))
