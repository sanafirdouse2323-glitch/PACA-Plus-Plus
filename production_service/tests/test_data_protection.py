from __future__ import annotations

import pytest

from paca_service.data_protection import (
    DataProtectionError,
    PolicyDefinitionError,
    inspect_and_transform,
    policy_definition_digest,
    validate_policy_definition,
)


def policy(*, email: str = "redact", phone: str = "redact",
           payment_card: str = "block", credential: str = "block",
           pan: str = "block", allowed_actions: list[str] | None = None):
    return {
        "schema_version": 1,
        "allowed_actions": allowed_actions or ["file.read", "document.read"],
        "data_protection": [
            {"detector": "email", "input_action": email, "output_action": email},
            {"detector": "phone", "input_action": phone, "output_action": phone},
            {"detector": "payment_card", "input_action": payment_card, "output_action": payment_card},
            {"detector": "credential", "input_action": credential, "output_action": credential},
            {"detector": "pan", "input_action": pan, "output_action": pan},
        ],
    }


def test_policy_requires_exact_detector_coverage_and_unique_actions():
    with pytest.raises(PolicyDefinitionError):
        validate_policy_definition({**policy(), "data_protection": policy()["data_protection"][:-1]})
    invalid = policy()
    invalid["allowed_actions"] = ["file.read", "file.read"]
    with pytest.raises(PolicyDefinitionError):
        validate_policy_definition(invalid)


def test_email_is_redacted_without_mutating_the_input_or_logging_the_value():
    original = {"message": "Contact Sana at sana@example.test for help"}
    result = inspect_and_transform(policy(), original, channel="input", action="file.read")
    assert result.outcome == "redact"
    assert result.value == {"message": "Contact Sana at [REDACTED:EMAIL] for help"}
    assert original["message"].endswith("sana@example.test")
    assert "sana@example.test" not in repr(result.audit_summary(channel="input"))
    assert result.findings == ({
        "detector": "email", "classification": "confidential", "action": "redact", "count": 1
    },)


def test_output_channel_uses_output_action_and_returns_redacted_content():
    configured = policy(email="allow")
    configured["data_protection"][0]["output_action"] = "redact"
    result = inspect_and_transform(
        configured, {"content": "mail me at user@example.test"},
        channel="output", action="file.read"
    )
    assert result.outcome == "redact"
    assert result.value["content"] == "mail me at [REDACTED:EMAIL]"


@pytest.mark.parametrize(
    "detector_value,detector",
    [
        ("4111 1111 1111 1111", "payment_card"),
        ("password=very-secret-value", "credential"),
        ("ABCDE1234F", "pan"),
    ],
)
def test_restricted_data_is_blocked_before_release(detector_value: str, detector: str):
    result = inspect_and_transform(
        policy(), {"payload": detector_value}, channel="output", action="file.read"
    )
    assert result.outcome == "block"
    assert result.value is None
    assert any(item["detector"] == detector and item["action"] == "block"
               for item in result.findings)
    assert detector_value not in repr(result.audit_summary(channel="output"))


def test_policy_action_outside_allowlist_is_blocked_even_without_detected_data():
    result = inspect_and_transform(
        policy(), {"body": "ordinary text"}, channel="input", action="file.delete"
    )
    assert result.outcome == "block"
    assert result.reason == "enterprise_policy_action_denied"
    assert result.value is None


def test_allow_does_not_rewrite_values_and_policy_digest_is_stable():
    definition = policy(email="allow", phone="allow")
    first = policy_definition_digest(definition)
    second = policy_definition_digest(validate_policy_definition(definition))
    result = inspect_and_transform(
        definition, {"body": "user@example.test"}, channel="input", action="file.read"
    )
    assert first == second
    assert result.outcome == "allow"
    assert result.value == {"body": "user@example.test"}


def test_complex_or_oversized_payload_fails_closed():
    deep = "value"
    for _ in range(20):
        deep = {"nested": deep}
    with pytest.raises(DataProtectionError, match="complexity_limit"):
        inspect_and_transform(policy(), deep, channel="input", action="file.read")
    with pytest.raises(DataProtectionError, match="string_limit"):
        inspect_and_transform(
            policy(), {"body": "x" * 100_001}, channel="input", action="file.read"
        )


def test_no_sensitive_values_are_returned_in_findings():
    raw_email = "private.person@example.test"
    result = inspect_and_transform(
        policy(), {"nested": [{"message": raw_email}]},
        channel="input", action="file.read"
    )
    assert raw_email not in repr(result.findings)
    assert raw_email not in repr(result.audit_summary(channel="input"))
