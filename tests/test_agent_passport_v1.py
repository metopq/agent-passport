import json, unittest
from datetime import date
from agent_passport import (
    AuditLedger,
    audit_registry,
    cascade_revoke,
    detect_sod_conflicts,
    export_mermaid_graph,
    issue_delegated_passport,
    issue_passport,
    rotate_expiry,
    score_blast_radius,
    sign_passport,
    to_markdown,
    to_sarif,
    verify_passport_signature,
)
from agent_passport.mcp_server import handle_request

class TestAgentPassportV1(unittest.TestCase):
    def test_signing_and_tamper_detection(self):
        reg = {"agents": []}
        p = issue_passport(reg, "bot-1", "rashid", ["docs:read"], "2027-09-01", secret="s3cr3t")
        self.assertTrue(verify_passport_signature(p, "s3cr3t"))
        p["scopes"].append("admin")
        self.assertFalse(verify_passport_signature(p, "s3cr3t"))

    def test_delegation_attenuation_blocks_escalation(self):
        parent = {"id": "p", "owner": "rashid", "scopes": ["docs:read", "mail:read"], "max_daily_usd": 50.0, "delegation_depth": 0}
        child = issue_delegated_passport(parent, "c", ["docs:read"], "2027-06-01", max_daily_usd=10.0)
        self.assertEqual(child["delegation_depth"], 1)
        with self.assertRaises(ValueError):
            issue_delegated_passport(parent, "bad", ["payments:send"], "2027-06-01")
        with self.assertRaises(ValueError):
            issue_delegated_passport(parent, "bad-budget", ["docs:read"], "2027-06-01", max_daily_usd=999.0)

    def test_cascade_revocation_and_hash_ledger(self):
        ledger = AuditLedger()
        reg = {"agents": []}
        p = issue_passport(reg, "root", "rashid", ["docs:read"], "2027-06-01", ledger=ledger)
        c1 = issue_delegated_passport(p, "child-1", ["docs:read"], "2027-06-01")
        reg["agents"].append(c1)
        c2 = issue_delegated_passport(c1, "child-2", ["docs:read"], "2027-06-01")
        reg["agents"].append(c2)
        res = cascade_revoke(reg, "root", ledger=ledger)
        self.assertEqual(set(res["revoked_ids"]), {"root", "child-1", "child-2"})
        ok, bad_idx = ledger.verify_chain()
        self.assertTrue(ok)
        self.assertIsNone(bad_idx)
        # Tamper with ledger entry
        ledger.entries[0]["actor"] = "attacker"
        ok2, bad_idx2 = ledger.verify_chain()
        self.assertFalse(ok2)
        self.assertEqual(bad_idx2, 0)

    def test_sod_compliance_sarif_mermaid_and_mcp(self):
        conflicts = detect_sod_conflicts(["invoices:create", "payments:approve"])
        self.assertEqual(len(conflicts), 1)
        reg = {"agents": [
            {"id": "a1", "owner": "rashid", "status": "active", "expires_on": "2027-01-01", "scopes": ["invoices:create", "payments:approve"]},
            {"id": "a2", "owner": "", "parent_id": "a1", "status": "active", "expires_on": "2026-01-01", "inherits_human_creds": True, "scopes": ["*"]},
        ]}
        audit = audit_registry(reg, today=date(2026, 12, 21))
        self.assertFalse(audit["compliant"])
        self.assertIn("flowchart LR", export_mermaid_graph(reg))
        self.assertIn("SOC2-CC6.3", to_markdown(audit, reg))
        sarif = json.loads(to_sarif(audit))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(rotate_expiry(reg, "a2", "2027-12-31")["rotated"])
        mcp = handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "score_agent_blast_radius", "arguments": {"scopes": ["invoices:create", "payments:approve"]}}})
        self.assertIn("sod_conflicts", mcp["result"]["content"][0]["text"])

if __name__ == "__main__":
    unittest.main()
