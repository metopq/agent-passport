"""Fleet lifecycle auditing, cascade revocation, Mermaid graph, SARIF, and Markdown reporting."""
from __future__ import annotations
import hashlib, json
from datetime import date
from typing import Any, Mapping, Sequence
from agent_passport.crypto import AuditLedger, canonical_hash, sign_passport, verify_passport_signature
from agent_passport.policy import detect_sod_conflicts, map_compliance_controls, score_blast_radius


def registry_sha256(registry: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(registry, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def issue_passport(
    registry: dict[str, Any],
    agent_id: str,
    owner: str,
    scopes: Sequence[str],
    expires_on: str,
    *,
    max_daily_usd: float = 25.0,
    human_approval_required: bool = True,
    allowed_egress: Sequence[str] = (),
    secret: str | None = None,
    ledger: AuditLedger | None = None,
) -> dict[str, Any]:
    passport: dict[str, Any] = {
        "id": agent_id,
        "owner": owner,
        "status": "active",
        "delegation_depth": 0,
        "scopes": list(scopes),
        "expires_on": expires_on,
        "inherits_human_creds": False,
        "max_daily_usd": max_daily_usd,
        "allowed_egress": list(allowed_egress),
        "human_approval_required": human_approval_required,
    }
    if secret:
        passport = sign_passport(passport, secret)
    registry.setdefault("agents", []).append(passport)
    if ledger is not None:
        ledger.append("ISSUE_PASSPORT", agent_id, actor=owner or "system", details={"scopes": list(scopes), "expires_on": expires_on})
    return passport


def revoke_agent(
    registry: dict[str, Any],
    agent_id: str,
    reason: str = "manual_kill_switch",
    *,
    ledger: AuditLedger | None = None,
) -> dict[str, Any]:
    for a in registry.get("agents", []):
        if a.get("id") == agent_id:
            a["status"] = "revoked"
            a["revocation_reason"] = reason
            if ledger is not None:
                ledger.append("REVOKE_AGENT", agent_id, details={"reason": reason})
            return {"revoked": True, "agent_id": agent_id, "reason": reason}
    return {"revoked": False, "agent_id": agent_id, "error": "not_found"}


def cascade_revoke(
    registry: dict[str, Any],
    root_agent_id: str,
    reason: str = "compromised_parent",
    *,
    ledger: AuditLedger | None = None,
) -> dict[str, Any]:
    """Revoke a compromised agent AND every downstream sub-agent delegated from it."""
    agents = registry.get("agents", [])
    children_map: dict[str, list[str]] = {}
    for a in agents:
        pid = a.get("parent_id")
        if pid:
            children_map.setdefault(str(pid), []).append(str(a.get("id")))

    queue = [root_agent_id]
    visited: list[str] = []
    while queue:
        curr = queue.pop(0)
        if curr in visited:
            continue
        visited.append(curr)
        queue.extend(children_map.get(curr, []))

    revoked_ids: list[str] = []
    for aid in visited:
        res = revoke_agent(registry, aid, reason=reason, ledger=ledger)
        if res.get("revoked"):
            revoked_ids.append(aid)
    return {"root_agent_id": root_agent_id, "revoked_ids": revoked_ids, "count": len(revoked_ids)}


def rotate_expiry(
    registry: dict[str, Any],
    agent_id: str,
    new_expires_on: str,
    *,
    ledger: AuditLedger | None = None,
) -> dict[str, Any]:
    for a in registry.get("agents", []):
        if a.get("id") == agent_id:
            old = a.get("expires_on")
            a["expires_on"] = new_expires_on
            if ledger is not None:
                ledger.append("ROTATE_EXPIRY", agent_id, details={"old": old, "new": new_expires_on})
            return {"rotated": True, "agent_id": agent_id, "old_expiry": old, "new_expiry": new_expires_on}
    return {"rotated": False, "agent_id": agent_id, "error": "not_found"}


def audit_registry(
    registry: Mapping[str, Any],
    *,
    today: date | None = None,
    warn_days: int = 30,
    max_delegation_depth: int = 3,
    hmac_secret: str | None = None,
) -> dict[str, Any]:
    ref = today or date.today()
    agents = registry.get("agents", [])
    issues: list[dict[str, Any]] = []
    agent_scores: dict[str, dict[str, Any]] = {}
    active = 0
    revoked = 0

    def add_issue(aid: str, sev: str, rule: str, msg: str) -> None:
        issues.append({
            "agent_id": aid,
            "severity": sev,
            "rule": rule,
            "issue": msg,
            "controls": map_compliance_controls(rule),
        })

    for a in agents:
        aid = str(a.get("id", "unknown"))
        status = str(a.get("status", "active")).lower()
        if status == "revoked":
            revoked += 1
            continue
        active += 1

        scopes = list(a.get("scopes", []))
        if not a.get("owner"):
            add_issue(aid, "HIGH", "missing_owner", "Missing named human owner.")
        if a.get("inherits_human_creds"):
            add_issue(aid, "CRITICAL", "shared_human_creds", "Agent inherits creator credentials instead of a scoped NHI.")
        if hmac_secret is not None and not verify_passport_signature(a, hmac_secret):
            add_issue(aid, "CRITICAL", "invalid_signature", "Passport HMAC-SHA256 signature missing or invalid.")

        exp_raw = a.get("expires_on")
        missing_exp = not bool(exp_raw)
        if missing_exp:
            add_issue(aid, "HIGH", "missing_expiry", "Missing expiration date.")
        else:
            days_left = (date.fromisoformat(str(exp_raw)) - ref).days
            if days_left < 0:
                add_issue(aid, "CRITICAL", "expired_passport", f"Passport expired {abs(days_left)} day(s) ago.")
            elif days_left <= warn_days:
                add_issue(aid, "WARNING", "expiring_soon", f"Passport expires in {days_left} day(s).")

        if int(a.get("delegation_depth", 0)) > max_delegation_depth:
            add_issue(aid, "HIGH", "excessive_delegation_depth", f"Delegation depth {a.get('delegation_depth')} exceeds max {max_delegation_depth}.")

        if a.get("max_daily_usd") is None:
            add_issue(aid, "WARNING", "missing_budget_cap", "No max_daily_usd budget ceiling defined.")

        for conflict in detect_sod_conflicts(scopes):
            add_issue(aid, "CRITICAL", "sod_conflict", f"SoD conflict {conflict['pair']}: {conflict['reason']}")

        br = score_blast_radius(
            scopes,
            inherits_human_creds=bool(a.get("inherits_human_creds")),
            unrestricted_egress="egress:unrestricted" in {s.lower() for s in scopes},
            missing_hitl=not bool(a.get("human_approval_required", True)),
            missing_expiry=missing_exp,
        )
        agent_scores[aid] = br
        if br["tier"] == "CRITICAL":
            add_issue(aid, "HIGH", "critical_blast_radius", f"Critical blast radius ({br['score']}/100): {br['high_priv_scopes']}")

    avg_br = round(sum(v["score"] for v in agent_scores.values()) / len(agent_scores), 1) if agent_scores else 0.0
    fleet_posture = max(0.0, round(100.0 - sum(20 if i["severity"] == "CRITICAL" else 10 if i["severity"] == "HIGH" else 3 for i in issues), 1))
    return {
        "registry_sha256": registry_sha256(registry),
        "total_agents": len(agents),
        "active": active,
        "revoked": revoked,
        "avg_blast_radius": avg_br,
        "fleet_posture_score": fleet_posture,
        "compliant": not any(i["severity"] in {"CRITICAL", "HIGH"} for i in issues),
        "agent_scores": agent_scores,
        "issues": issues,
    }


def export_mermaid_graph(registry: Mapping[str, Any]) -> str:
    lines = ["flowchart LR"]
    for a in registry.get("agents", []):
        aid = str(a.get("id", "unknown")).replace("-", "_")
        raw_id = str(a.get("id", "unknown"))
        status = str(a.get("status", "active")).upper()
        label = f"{raw_id} ({status})"
        lines.append(f'    {aid}["{label}"]')
        pid = a.get("parent_id")
        if pid:
            psafe = str(pid).replace("-", "_")
            lines.append(f'    {psafe} -->|"delegates"| {aid}')
    return "\n".join(lines)


def to_sarif(audit: Mapping[str, Any], artifact_uri: str = "agent_registry.json") -> str:
    results = [
        {
            "ruleId": f"agent-passport/{i['rule']}",
            "level": "error" if i["severity"] in {"CRITICAL", "HIGH"} else "warning",
            "message": {"text": f"[{i['agent_id']}] {i['issue']} (Controls: {', '.join(i['controls'])})"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
        }
        for i in audit.get("issues", [])
    ]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "agent-passport", "version": "1.0.0"}}, "results": results}],
    }, indent=2)


def to_markdown(audit: Mapping[str, Any], registry: Mapping[str, Any] | None = None) -> str:
    status = "COMPLIANT" if audit["compliant"] else "NON-COMPLIANT"
    lines = [
        f"### Agent Passport Fleet Audit: {status}",
        f"- **Posture Score:** `{audit['fleet_posture_score']}/100` | **Avg Blast Radius:** `{audit['avg_blast_radius']}/100`",
        f"- **Active:** `{audit['active']}` | **Revoked:** `{audit['revoked']}` | **Registry Hash:** `{audit['registry_sha256']}`",
    ]
    if audit.get("issues"):
        lines.extend(["", "| Severity | Agent | Rule | Controls | Detail |", "| :--- | :--- | :--- | :--- | :--- |"])
        for i in audit["issues"]:
            ctrls = ", ".join(i.get("controls", []))
            lines.append(f"| {i['severity']} | `{i['agent_id']}` | `{i['rule']}` | `{ctrls}` | {i['issue']} |")
    if registry is not None:
        lines.extend(["", "#### Delegation Graph", "```mermaid", export_mermaid_graph(registry), "```"])
    return "\n".join(lines)
