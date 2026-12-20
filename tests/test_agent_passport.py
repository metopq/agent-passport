import unittest
from datetime import date
from agent_passport.core import audit_registry, registry_sha256, revoke_agent, rotate_expiry, score_blast_radius, to_markdown

class TestAgentPassport(unittest.TestCase):
    def test_audit_markdown_and_rotate(self):
        reg = {"agents": [
            {"id": "ag-1", "owner": "rashid", "expires_on": "2027-06-01", "scopes": ["docs:read"]},
            {"id": "ag-2", "owner": "", "expires_on": "2026-01-01", "inherits_human_creds": True, "scopes": ["*", "payments:send"]},
        ]}
        res = audit_registry(reg, today=date(2026, 12, 21))
        self.assertFalse(res["compliant"])
        self.assertIn("NON-COMPLIANT", to_markdown(res))
        self.assertEqual(len(registry_sha256(reg)), 16)
        self.assertTrue(rotate_expiry(reg, "ag-2", "2027-12-31")["rotated"])
        self.assertTrue(revoke_agent(reg, "ag-1")["revoked"])
        self.assertEqual(score_blast_radius(["*"], inherits_human_creds=True)["tier"], "HIGH")

if __name__ == "__main__":
    unittest.main()
