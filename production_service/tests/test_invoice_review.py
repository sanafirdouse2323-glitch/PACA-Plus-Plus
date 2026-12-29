import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
review = runpy.run_path(str(ROOT / "scripts/invoice_review.py"))


class InvoiceReview(unittest.TestCase):
    def test_pending_is_not_a_grant(self):
        check = review["scope_review"]
        both = ["invoice:classify", "document:read"]
        self.assertFalse(any(check(both, ["document:read"], "pending").values()))
        self.assertTrue(any(check(both, both, "pending").values()))
        self.assertTrue(any(check(["document:read"], [], "pending").values()))
        self.assertFalse(any(check(both, both, "dedicated").values()))
        self.assertTrue(any(check(both, both[:1], "dedicated").values()))
        self.assertTrue(any(check(both + ["read"], both + ["read"], "dedicated").values()))

    def test_evidence(self):
        validate = review["validate"]
        commit = "a" * 40
        report = {
            "commit": commit, "kind": "isolated_keycloak_postgres_opa_invoice",
            "policy_revision": json.loads((ROOT / "opa/data.json").read_text())["paca"]["meta"]["revision"],
            "verified_executions": 20, "latency_ms": {"p50": 1, "p95": 2, "max": 3},
            **dict.fromkeys(review["CHECKS"], True),
        }
        validate(report, commit)
        for change in [
            {"commit": "b" * 40}, {"policy_revision": "obsolete"}, {"verified_executions": 19},
            {"unexpected": True}, {"latency_ms": {"p50": 3, "p95": 2, "max": 1}},
            {"latency_ms": {"p50": 1, "p95": 2, "max": float("inf")}},
            *({key: 1} for key in review["CHECKS"]),
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(report | change, commit)
        with self.assertRaises(ValueError):
            review["unique"]([("key", 1), ("key", 2)])

    def test_policy_scope_contract(self):
        import re
        policy = (ROOT / "opa/policies/authz.rego").read_text()
        body = policy.split("invoice_classification_allowed if {", 1)[1].split("\n}", 1)[0]
        self.assertEqual(set(re.findall(r'^  "([^"]+)" in input\.principal\.scopes$', body, flags=re.MULTILINE)),
                         review["REQUIRED"])
