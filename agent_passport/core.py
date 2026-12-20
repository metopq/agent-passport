from __future__ import annotations

import hashlib
import json
from datetime import date
from typing import Any, Mapping, Sequence

HIGH_PRIV_SCOPES = {"*", "admin", "db:write", "secrets:read", "payments:send", "iam:manage", "code:deploy"}


def score_blast_radius(scopes: Sequence[str], *, inherits_human_creds: bool = False) -> dict[str, Any]:
    s_set = {s.lower() for s in scopes}
    hits = sorted(s_set & HIGH_PRIV_SCOPES)
    score = min(100, len(s_set) * 8 + len(hits) * 25 + (30 if inherits_human_creds else 0))
    tier = "CRITICAL" if score >= 70 else "HIGH" if score >= 45 else "MEDIUM" if score >= 20 else "LOW"
    return {"score": score, "tier": tier, "high_priv_scopes": hits}


def audit_registry(registry: Mapping[str, Any], *, today: date | None = None, warn_days: int = 30) -> dict[str, Any]:
    ref = today or date.today()
    agents = registry.get("agents", [])
    issues: list[dict[str, str]] = []
    active = 0
    revoked = 0

    for a in agents:
        aid = str(a.get("id", "unknown"))
        status = str(a.get("status", "active")).lower()
        if status == "revoked":
            revoked += 1
            continue
        active += 1
        if not a.get("owner"):
            issues.append({"agent_id": aid, "severity": "HIGH", "issue": "Missing named human owner"})
        if a.get("inherits_human_creds"):
            issues.append({"agent_id": aid, "severity": "CRITICAL", "issue": "Agent inherits creator credentials instead of scoped NHI"})
        exp_raw = a.get("expires_on")
        if not exp_raw:
            issues.append({"agent_id": aid, "severity": "HIGH", "issue": "Missing expiration date"})
        else:
            days_left = (date.fromisoformat(str(exp_raw)) - ref).days
            if days_left < 0:
                issues.append({"agent_id": aid, "severity": "CRITICAL", "issue": f"Passport expired {abs(days_left)} day(s) ago"})
            elif days_left <= warn_days:
                issues.append({"agent_id": aid, "severity": "WARNING", "issue": f"Passport expires in {days_left} day(s)"})
        br = score_blast_radius(a.get("scopes", []), inherits_human_creds=bool(a.get("inherits_human_creds")))
        if br["tier"] == "CRITICAL":
            issues.append({"agent_id": aid, "severity": "HIGH", "issue": f"Critical blast radius ({br['score']}/100): {br['high_priv_scopes']}"})

    return {
        "total_agents": len(agents),
        "active": active,
        "revoked": revoked,
        "compliant": not any(i["severity"] in {"CRITICAL", "HIGH"} for i in issues),
        "issues": issues,
    }


def revoke_agent(registry: dict[str, Any], agent_id: str, reason: str = "manual_kill_switch") -> dict[str, Any]:
    for a in registry.get("agents", []):
        if a.get("id") == agent_id:
            a["status"] = "revoked"
            a["revocation_reason"] = reason
            return {"revoked": True, "agent_id": agent_id, "reason": reason}
    return {"revoked": False, "agent_id": agent_id, "error": "not_found"}


def registry_sha256(registry: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(registry, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def rotate_expiry(registry: dict[str, Any], agent_id: str, new_expires_on: str) -> dict[str, Any]:
    for a in registry.get("agents", []):
        if a.get("id") == agent_id:
            old = a.get("expires_on")
            a["expires_on"] = new_expires_on
            return {"rotated": True, "agent_id": agent_id, "old_expiry": old, "new_expiry": new_expires_on}
    return {"rotated": False, "agent_id": agent_id, "error": "not_found"}


def to_markdown(audit: dict[str, Any]) -> str:
    status = "COMPLIANT" if audit["compliant"] else "NON-COMPLIANT"
    lines = [
        f"### Agent Passport Audit: {status}",
        f"- Active: **{audit['active']}** | Revoked: **{audit['revoked']}** | Total: **{audit['total_agents']}**",
    ]
    if audit["issues"]:
        lines.extend(["", "| Severity | Agent | Issue |", "| :--- | :--- | :--- |"])
        for i in audit["issues"]:
            lines.append(f"| {i['severity']} | `{i['agent_id']}` | {i['issue']} |")
    return "\n".join(lines)
