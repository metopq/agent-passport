import unittest
from datetime import date
from agent_passport.core import audit_registry, revoke_agent, score_blast_radius

class TestAgentPassport(unittest.TestCase):
    def test_audit_flags_expired_and_shared_creds(self):
        reg = {"agents": [
            {"id": "ag-1", "owner": "rashid", "expires_on": "2027-06-01", "scopes": ["docs:read"]},
            {"id": "ag-2", "owner": "", "expires_on": "2026-01-01", "inherits_human_creds": True, "scopes": ["*", "payments:send"]},
        ]}
        res = audit_registry(reg, today=date(2026, 12, 21))
        self.assertFalse(res["compliant"])
        self.assertTrue(any("expired" in i["issue"] for i in res["issues"]))
        self.assertTrue(any("inherits creator" in i["issue"] for i in res["issues"]))

    def test_revoke_and_blast_radius(self):
        reg = {"agents": [{"id": "ag-1", "status": "active", "scopes": ["*"]}]}
        self.assertEqual(score_blast_radius(["*"], inherits_human_creds=True)["tier"], "HIGH")
        self.assertTrue(revoke_agent(reg, "ag-1")["revoked"])
        self.assertEqual(reg["agents"][0]["status"], "revoked")

if __name__ == "__main__":
    unittest.main()
