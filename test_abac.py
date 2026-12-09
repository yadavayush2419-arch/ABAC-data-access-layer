"""Unit tests: scenario matrix, obligation enforcement, fail-closed behaviour, audit quality."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from audit import AuditLogger, read_audit
from catalog import ACTIONS, TABLES, USERS, make_env
from dal import AccessDenied, DataAccessLayer
from models import AccessRequest
from pdp import PolicyDecisionPoint, PolicyError
from scenarios import SCENARIOS, run_scenario

POLICY_FILE = Path(__file__).with_name("policies.json")


class AbacTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.log_path = Path(self._tmp.name) / "audit.log"
        self.pdp = PolicyDecisionPoint.from_file(POLICY_FILE)
        self.dal = DataAccessLayer(self.pdp, AuditLogger(self.log_path))


class TestScenarios(AbacTestCase):
    def test_every_scenario_matches_expectation(self):
        for sc in SCENARIOS:
            with self.subTest(scenario=sc.id, note=sc.note):
                decision = run_scenario(self.dal, sc).decision
                self.assertEqual(sc.expect, decision.effect, decision.reason)
                self.assertEqual(set(sc.via), set(decision.matched_rules))

    def test_three_personas_have_distinct_access(self):
        def readable(user_id):
            return {t for t in TABLES if self.pdp.decide(AccessRequest(
                USERS[user_id], TABLES[t], ACTIONS["read"], make_env())).allowed}
        self.assertEqual({"sales_orders", "customers"}, readable("alice"))
        self.assertEqual({"employee_salaries"}, readable("bob"))
        self.assertEqual({"sales_orders"}, readable("carol"))


class TestObligations(AbacTestCase):
    def test_pii_columns_are_masked_in_the_data(self):
        result = self.dal.query(USERS["alice"], "customers", env=make_env())
        idx = {c: i for i, c in enumerate(result.columns)}
        self.assertTrue(result.rows)
        for row in result.rows:
            self.assertEqual("***", row[idx["email"]])
            self.assertEqual("***", row[idx["phone"]])
            self.assertNotEqual("***", row[idx["name"]])

    def test_row_scope_filters_other_regions(self):
        result = self.dal.query(USERS["alice"], "sales_orders", env=make_env())
        regions = {row[result.columns.index("region")] for row in result.rows}
        self.assertEqual({"EMEA"}, regions)

    def test_partner_row_limit(self):
        result = self.dal.query(USERS["carol"], "sales_orders", env=make_env())
        self.assertEqual(3, len(result.rows))

    def test_pii_access_user_sees_unmasked_data(self):
        result = self.dal.query(USERS["bob"], "employee_salaries", env=make_env())
        self.assertNotIn("***", {row[result.columns.index("name")] for row in result.rows})

    def test_write_persists_only_when_permitted(self):
        row = {"emp_id": 200, "name": "Test", "department": "hr", "salary": 1}
        self.dal.insert(USERS["bob"], "employee_salaries", row, env=make_env())
        names = [r[1] for r in self.dal.query(USERS["bob"], "employee_salaries", env=make_env()).rows]
        self.assertIn("Test", names)
        with self.assertRaises(AccessDenied):
            self.dal.insert(USERS["alice"], "employee_salaries", row, env=make_env())

    def test_unresolvable_obligation_fails_closed(self):
        alice = {k: v for k, v in USERS["alice"].items() if k != "region"}
        with self.assertRaises(AccessDenied) as ctx:
            self.dal.query(alice, "sales_orders", env=make_env())
        self.assertIn("cannot resolve", ctx.exception.decision.reason)


class TestPdpSemantics(AbacTestCase):
    def test_missing_environment_is_denied(self):
        with self.assertRaises(AccessDenied):
            self.dal.query(USERS["bob"], "employee_salaries")  # no environment at all

    def test_unknown_table_and_action_are_denied_and_logged(self):
        with self.assertRaises(AccessDenied):
            self.dal.query(USERS["alice"], "no_such_table", env=make_env())
        with self.assertRaises(AccessDenied):
            self.dal.query(USERS["alice"], "customers", action="delete", env=make_env())
        self.assertEqual(2, len(read_audit(self.log_path, effect="deny")))

    def test_deny_overrides_permit(self):
        pdp = PolicyDecisionPoint.from_document({"rules": [
            {"id": "P", "effect": "permit", "actions": ["read"], "conditions": []},
            {"id": "D", "effect": "deny", "actions": ["read"],
             "conditions": [{"attr": "user.id", "op": "eq", "value": "x"}]},
        ]})
        decision = pdp.decide(AccessRequest({"id": "x"}, {}, {"name": "read"}, {}))
        self.assertFalse(decision.allowed)
        self.assertEqual(["D"], decision.matched_rules)

    def test_invalid_policies_are_rejected(self):
        bad_documents = [
            {"rules": [{"id": "A", "effect": "maybe", "actions": ["read"], "conditions": []}]},
            {"rules": [{"id": "A", "effect": "deny", "actions": ["read"],
                        "conditions": [{"attr": "user.x", "op": "like", "value": 1}]}]},
            {"rules": [{"id": "A", "effect": "deny", "actions": ["read"],
                        "conditions": [{"attr": "user.x", "op": "eq"}]}]},
        ]
        for doc in bad_documents:
            with self.subTest(doc=doc), self.assertRaises(PolicyError):
                PolicyDecisionPoint.from_document(doc)


class TestAudit(AbacTestCase):
    def test_every_decision_is_logged_with_context(self):
        for sc in SCENARIOS:
            run_scenario(self.dal, sc)
        records = read_audit(self.log_path)
        self.assertEqual(len(SCENARIOS), len(records))
        record = records[1]  # alice reading customers
        for key in ("timestamp", "request_id", "policy_version", "decision", "reason",
                    "matched_rules", "subject", "action", "resource", "attributes",
                    "obligations", "trace", "outcome"):
            self.assertIn(key, record)
        self.assertEqual("alice", record["subject"])
        self.assertEqual(2, record["attributes"]["resource"]["sensitivity"])
        self.assertIn("rows_returned", record["outcome"])

    def test_audit_log_never_contains_row_data(self):
        self.dal.query(USERS["alice"], "customers", env=make_env())
        self.assertNotIn("example.com", self.log_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
