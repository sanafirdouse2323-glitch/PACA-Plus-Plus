from unittest.mock import patch

from paca_service.assurance import registry_review
from paca_service.monitor import checked_cycle


def test_linkage_and_limits():
    items = {
        "applications": [{"application_id": "a", "model": "m", "status": "pending",
                          "data_scopes": ["private"], "purpose": "secret"}],
        "risks": [{"risk_id": "r", "application_id": "a", "status": "mitigating"}],
        "mitigations": [{"risk_id": "r", "mitigation_id": "t", "status": "open"}],
        "mitigation_evidence": [
            {"risk_id": "r", "mitigation_id": "t", "evidence_id": "e",
             "verification_status": "pending"},
            {"risk_id": "other", "mitigation_id": "t", "evidence_id": "wrong"},
        ],
    }
    snapshot = {"items": items, "summary": {k: {"total": len(v)} for k, v in items.items()}}
    review = registry_review(snapshot)
    assert review["all_governance_rows_visible"]
    assert "private" not in str(review) and "secret" not in str(review)
    component = review["components"][0]
    assert component["evidence_ids"] == ["e"]
    assert {"not_approved", "risk_treatment_open", "task_open", "evidence_review_required"} <= set(
        component["review_flags"]
    )
    snapshot["summary"]["risks"]["total"] = 2
    result = registry_review(snapshot)["components"][0]
    assert "limited_snapshot" in result["review_flags"]
    assert result["registry_sha256"] == component["registry_sha256"]
    items["applications"][0]["model"] = "m2"
    assert registry_review(snapshot)["components"][0]["registry_sha256"] != result["registry_sha256"]


def test_timeout_guard_cancelled():
    with patch("paca_service.monitor.Timer") as timer, patch(
        "paca_service.monitor.evaluate", return_value=False
    ):
        assert not checked_cycle(None, "test")
        timer.return_value.start.assert_called_once()
        timer.return_value.cancel.assert_called_once()


def test_numeric_card_field_is_protected_in_both_directions():
    from paca_service.data_protection import inspect_and_transform

    policy = {"allowed_actions": ["demo.read"], "data_protection": [
        {"detector": detector, "input_action": "block", "output_action": "redact"}
        for detector in ("credential", "payment_card", "pan", "email", "phone")
    ]}
    value = [{"cardNumber": 1234567890123, "order_id": 1234567890123}]
    assert inspect_and_transform(policy, value, channel="input", action="demo.read").blocked
    result = inspect_and_transform(policy, value, channel="output", action="demo.read")
    assert result.value == [{"cardNumber": "[REDACTED:PAYMENT_CARD]", "order_id": 1234567890123}]
    assert result.findings[0]["classification"] == "restricted"
    assert "1234567890123" not in str(result.findings)
