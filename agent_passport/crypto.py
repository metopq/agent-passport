"""Cryptographic signing, delegated attenuation, and tamper-evident audit ledger."""
from __future__ import annotations
import hashlib, hmac, json
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

GENESIS_HASH = "0" * 64


def canonical_hash(payload: Mapping[str, Any]) -> str:
    clean = {k: v for k, v in payload.items() if k != "signature"}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def sign_passport(passport: Mapping[str, Any], secret: str) -> dict[str, Any]:
    digest = canonical_hash(passport).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), digest, hashlib.sha256).hexdigest()
    out = dict(passport)
    out["signature"] = {
        "alg": "HS256",
        "digest_sha256": digest.decode("ascii"),
        "value": sig,
        "signed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    return out


def verify_passport_signature(passport: Mapping[str, Any], secret: str) -> bool:
    sig_obj = passport.get("signature")
    if not isinstance(sig_obj, Mapping) or sig_obj.get("alg") != "HS256":
        return False
    digest = canonical_hash(passport).encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), digest, hashlib.sha256).hexdigest()
    return hmac.compare_digest(str(sig_obj.get("value", "")), expected)


def issue_delegated_passport(
    parent: Mapping[str, Any],
    child_id: str,
    requested_scopes: Sequence[str],
    expires_on: str,
    *,
    secret: str | None = None,
    max_daily_usd: float | None = None,
) -> dict[str, Any]:
    """Mint a child passport strictly attenuated from parent (child scopes must be subset of parent)."""
    parent_scopes = set(str(s).lower() for s in parent.get("scopes", []))
    child_scopes = [str(s) for s in requested_scopes]
    escalated = [s for s in child_scopes if s.lower() not in parent_scopes and "*" not in parent_scopes]
    if escalated:
        raise ValueError(f"Scope escalation blocked: child requested {escalated} not held by parent '{parent.get('id')}'.")

    parent_budget = parent.get("max_daily_usd")
    effective_budget = max_daily_usd
    if parent_budget is not None and max_daily_usd is not None and max_daily_usd > float(parent_budget):
        raise ValueError(f"Budget escalation blocked: child cap ${max_daily_usd} exceeds parent cap ${parent_budget}.")
    if effective_budget is None:
        effective_budget = parent_budget

    depth = int(parent.get("delegation_depth", 0)) + 1
    child: dict[str, Any] = {
        "id": child_id,
        "owner": parent.get("owner", ""),
        "status": "active",
        "parent_id": parent.get("id"),
        "parent_sha256": canonical_hash(parent),
        "delegation_depth": depth,
        "scopes": child_scopes,
        "expires_on": expires_on,
        "inherits_human_creds": False,
        "max_daily_usd": effective_budget,
        "allowed_egress": list(parent.get("allowed_egress", [])),
        "human_approval_required": bool(parent.get("human_approval_required", True)),
    }
    return sign_passport(child, secret) if secret else child


class AuditLedger:
    """Append-only SHA-256 hash-chained audit ledger for passport lifecycle events."""

    def __init__(self, entries: Sequence[Mapping[str, Any]] | None = None) -> None:
        self.entries: list[dict[str, Any]] = [dict(e) for e in (entries or [])]

    def append(self, action: str, agent_id: str, actor: str = "system", details: Mapping[str, Any] | None = None) -> dict[str, Any]:
        prev = self.entries[-1]["entry_hash"] if self.entries else GENESIS_HASH
        body = {
            "index": len(self.entries),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "action": action,
            "agent_id": agent_id,
            "actor": actor,
            "details": dict(details or {}),
            "prev_hash": prev,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        body["entry_hash"] = hashlib.sha256(canonical).hexdigest()
        self.entries.append(body)
        return body

    def verify_chain(self) -> tuple[bool, int | None]:
        """Return (True, None) if intact, else (False, first_corrupted_index)."""
        prev = GENESIS_HASH
        for idx, entry in enumerate(self.entries):
            if entry.get("prev_hash") != prev:
                return False, idx
            check = {k: v for k, v in entry.items() if k != "entry_hash"}
            canonical = json.dumps(check, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected = hashlib.sha256(canonical).hexdigest()
            if entry.get("entry_hash") != expected:
                return False, idx
            prev = expected
        return True, None

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(e, sort_keys=True) for e in self.entries)
