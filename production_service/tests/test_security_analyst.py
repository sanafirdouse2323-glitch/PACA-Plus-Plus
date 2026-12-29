from __future__ import annotations

import json

import httpx
import pytest

from paca_service.security_analyst import AnalystConfig, SecurityAnalyst


def _alert() -> dict[str, object]:
    return {
        "alert_id": "00000000-0000-0000-0000-000000000001",
        "rule_id": "repeated_authorization_denials_v1",
        "severity": "high",
        "source_event_type": "authorization_denied",
        "event_count": 8,
        "evidence_event_ids": [101, 102, 103],
        "principal_id": "private-user@example.test",
        "description": "Must not be sent to the model.",
    }


def _events() -> list[dict[str, object]]:
    return [
        {
            "event_id": event_id,
            "event_type": "authorization_denied",
            "action": action,
            "reason_code": "policy_denied",
            "policy_revision": "sha256:abc",
            "occurred_at": "2026-12-06T10:00:00+00:00",
            "principal_id": "private-user@example.test",
            "resource_id": "/private/customer-records",
            "details": {"secret": "private@example.test"},
        }
        for event_id, action in ((101, "file.read"), (102, "file.export"), (103, "file.export"))
    ]


def test_rules_fallback_uses_evidence_and_never_receives_private_event_fields():
    result = SecurityAnalyst().analyze(_alert(), _events())

    assert result["analysis_mode"] == "rules_fallback"
    assert result["model_status"] == "not_configured"
    assert result["classification"] == "policy_evasion"
    assert result["severity"] == "high"
    assert result["evidence_event_ids"] == [101, 102, 103]
    assert "review_entitlements" in result["recommended_actions"]
    assert result["autonomous_actions_taken"] == []


def test_model_analysis_is_schema_checked_and_only_receives_minimized_evidence():
    expected = {
        "classification": "policy_evasion",
        "severity": "high",
        "confidence": 0.91,
        "assessment": "Repeated denied exports indicate a possible policy-evasion attempt.",
        "evidence_event_ids": [101, 102],
        "recommended_actions": ["inspect_policy", "open_incident"],
        "caveats": ["The records show denied attempts; no successful export is established."],
    }
    captured: dict[str, object] = {}

    def respond(request: httpx.Request) -> httpx.Response:
        captured["authorization"] = request.headers.get("authorization")
        body = json.loads(request.content)
        user_content = json.loads(body["messages"][1]["content"])
        captured["user_content"] = user_content
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(expected)}}]},
        )

    analyst = SecurityAnalyst(
        AnalystConfig(
            api_url="https://model.example.test/v1/chat/completions",
            model="security-review-model",
            api_key="synthetic-test-key",
        ),
        transport=httpx.MockTransport(respond),
    )
    result = analyst.analyze(_alert(), _events())

    assert result["analysis_mode"] == "ai_model"
    assert result["model_status"] == "available"
    assert result["classification"] == "policy_evasion"
    assert result["evidence_event_ids"] == [101, 102]
    assert result["autonomous_actions_taken"] == []
    assert captured["authorization"] == "Bearer synthetic-test-key"
    assert "synthetic-test-key" not in repr(analyst.config)
    user_content = json.dumps(captured["user_content"])
    assert "private-user@example.test" not in user_content
    assert "private@example.test" not in user_content
    assert "/private/customer-records" not in user_content
    assert "private" not in user_content.lower()


def test_model_evidence_citations_outside_retrieved_set_are_rejected_to_rules_fallback():
    expected = {
        "classification": "unknown",
        "severity": "high",
        "confidence": 0.9,
        "assessment": "This answer cites an event that was never retrieved as evidence.",
        "evidence_event_ids": [999],
        "recommended_actions": ["monitor_activity"],
        "caveats": [],
    }
    analyst = SecurityAnalyst(
        AnalystConfig(
            api_url="https://model.example.test/v1/chat/completions",
            model="security-review-model",
        ),
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200,
                json={"choices": [{"message": {"content": json.dumps(expected)}}]},
            )
        ),
    )

    result = analyst.analyze(_alert(), _events())

    assert result["analysis_mode"] == "rules_fallback"
    assert result["model_status"] == "unavailable"
    assert result["model_error_code"] == "analysis_validation_error"
    assert result["evidence_event_ids"] == [101, 102, 103]


def test_model_cannot_cite_linked_event_omitted_from_bounded_pack():
    events = [{**_events()[0], "event_id": i} for i in range(1, 102)]
    alert = {**_alert(), "evidence_event_ids": list(range(1, 102))}
    expected = {
        "classification": "unknown", "severity": "high", "confidence": 0.9,
        "assessment": "This response cites an event outside the actual model input.",
        "evidence_event_ids": [101], "recommended_actions": ["monitor_activity"], "caveats": [],
    }
    def responder(request):
        evidence = json.loads(json.loads(request.content)["messages"][1]["content"])
        assert [event["event_id"] for event in evidence["events"]] == list(range(1, 101))
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(expected)}}]})
    analyst = SecurityAnalyst(
        AnalystConfig(api_url="https://model.example.test/triage", model="review"),
        transport=httpx.MockTransport(responder),
    )
    result = analyst.analyze(alert, events)
    assert result["analysis_mode"] == "rules_fallback"
    assert result["evidence_count"] == 100
    assert result["missing_evidence_count"] == 1
    assert 101 not in result["evidence_event_ids"]


@pytest.mark.parametrize("content", [
    '{"classification":"unknown","classification":"policy_evasion","severity":"high",'
    '"confidence":0.9,"assessment":"Synthetic duplicate field should be rejected.",'
    '"evidence_event_ids":[101],"recommended_actions":["monitor_activity"]}',
    '{"classification":"unknown","severity":"high","confidence":0.9,'
    '"assessment":"Synthetic coerced identifier should be rejected.",'
    '"evidence_event_ids":["101"],"recommended_actions":["monitor_activity"]}',
])
def test_analyst_rejects_ambiguous_or_coerced_model_findings(content):
    analyst = SecurityAnalyst(
        AnalystConfig(api_url="https://model.example.test/triage", model="review"),
        transport=httpx.MockTransport(lambda req: httpx.Response(
            200, json={"choices": [{"message": {"content": content}}]},
        )),
    )
    result = analyst.analyze(_alert(), _events())
    assert result["analysis_mode"] == "rules_fallback"
    assert result["model_error_code"] == "invalid_model_response"


def test_analyst_excludes_unlinked_duplicate_and_invalid_timestamp_evidence():
    events = _events()
    events[0]["occurred_at"] = "synthetic confidential text"
    events += [dict(events[0]), {**events[0], "event_id": 999}]
    pack = SecurityAnalyst._evidence_pack(_alert(), events)
    assert [event["event_id"] for event in pack["events"]] == [101, 102, 103]
    assert pack["events"][0]["occurred_at"] is None
    assert "synthetic confidential text" not in json.dumps(pack)
    result = SecurityAnalyst().analyze(_alert(), events)
    assert result["evidence_count"] == 3
    assert result["missing_evidence_count"] == 0


@pytest.mark.parametrize(
    "config",
    [
        {"api_url": "http://model.example.test/v1/chat/completions", "model": "demo"},
        {"api_url": "https://user:pass@model.example.test/v1/chat/completions", "model": "demo"},
        {"api_url": "https://model.example.test/v1/chat/completions?token=unsafe", "model": "demo"},
        {"api_url": "https://model.example.test/v1/chat/completions"},
    ],
)
def test_analyst_rejects_unsafe_or_partial_configuration(config: dict[str, str]):
    with pytest.raises(ValueError):
        AnalystConfig(**config)


def test_active_ai_policy_context_flags_attempts_outside_allowlist():
    result = SecurityAnalyst().analyze(
        _alert(),
        _events(),
        ai_context={
            "application_id": "safe-app-id",
            "status": "approved",
            "active_policy_version": 2,
            "allowed_actions": ["file.read"],
            "owner_subject": "must-not-be-forwarded",
            "purpose": "must-not-be-forwarded",
        },
    )

    assert result["classification"] == "excessive_agency"
    assert "1 attempted action(s) fell outside" in result["assessment"]
    evidence = SecurityAnalyst._evidence_pack(_alert(), _events(), {
        "application_id": "safe-app-id",
        "status": "approved",
        "active_policy_version": 2,
        "allowed_actions": ["file.read"],
        "purpose": "must-not-be-forwarded",
    })
    assert evidence["ai_workload"] == {
        "registered": True,
        "application_id": "safe-app-id",
        "status": "approved",
        "active_policy_version": 2,
        "allowed_actions": ["file.read"],
    }
    assert "must-not-be-forwarded" not in json.dumps(evidence)
