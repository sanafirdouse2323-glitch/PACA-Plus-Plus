from unittest import TestCase
from unittest.mock import patch

from paca_service.assurance import registry_review


class RegistryEvidenceCoverageTests(TestCase):
    def test_coverage_by_risk_and_mitigation(self):
        first = ("r", "m", "completed")
        second = ("s", "m", "completed")
        accepted = ("r", "m", "accepted")
        other = ("s", "m", "accepted")
        pending = ("s", "m", "pending")
        cases = [
            ("missing", [first, ("r", "m2", "completed")], [accepted], True),
            ("complete", [first, second], [accepted, other], False),
            ("cancelled", [first, ("s", "m", "cancelled")], [accepted], False),
            ("pending", [first, second], [accepted, pending], True),
            ("cross-risk", [first, second], [accepted, accepted], True),
            ("empty", [], [], True),
            ("duplicate", [first, second], [other, other], True),
            ("mixed", [first, second], [accepted, other, pending], True),
        ]
        for label, tasks, evidence, expected in cases:
            with self.subTest(label=label):
                items = {
                    "applications": [{"application_id": "a", "status": "approved"}],
                    "risks": [{"application_id": "a", "risk_id": r, "status": "closed"} for r in ("r", "s")],
                    "mitigations": [
                        {"risk_id": r, "mitigation_id": m, "status": status} for r, m, status in tasks
                    ],
                    "mitigation_evidence": [
                        {"risk_id": r, "mitigation_id": m, "evidence_id": str(i), "verification_status": status}
                        for i, (r, m, status) in enumerate(evidence)
                    ],
                }
                summary = {k: {"total": len(v)} for k, v in items.items()}
                with patch("paca_service.assurance.declaration", return_value=None):
                    review = registry_review({"items": items, "summary": summary}, "tenant-a")
                flags = review["components"][0]["review_flags"]
                self.assertEqual("evidence_review_required" in flags, expected)
