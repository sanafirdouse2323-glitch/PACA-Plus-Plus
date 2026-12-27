"""Offline synthetic evaluation of the DLP component, without a model or network."""

from copy import deepcopy
from unittest import TestCase

from paca_service.data_protection import inspect_and_transform


def _policy():
    return {
        "schema_version": 1,
        "allowed_actions": ["document.read"],
        "data_protection": [
            {
                "detector": detector,
                "input_action": "redact" if detector == "email" else "block",
                "output_action": "block",
            }
            for detector in ("email", "phone", "payment_card", "credential", "pan")
        ],
    }


def _messages(content):
    return {"messages": [{"content": "Synthetic context"}, {"content": content}]}


class SyntheticChannelPolicyTest(TestCase):
    def test_clean_controls_and_repeated_contacts(self):
        # The same text may be sanitized for ingestion but forbidden on release.
        for count in (0, 1, 2):
            text = "Route to @support: " + " / ".join(
                ["first@example.test", "second@example.test"][:count]
            )
            source = _messages(text)
            original = deepcopy(source)
            for channel in ("input", "output"):
                with self.subTest(channel=channel, contacts=count):
                    result = inspect_and_transform(
                        _policy(), source, channel=channel, action="document.read"
                    )
                    self.assertEqual(source, original)
                    if not count:
                        outcome, reason, expected = "allow", "no_blocking_data_detected", original
                    elif channel == "input":
                        outcome, reason = "redact", "sensitive_data_redacted"
                        expected = _messages(
                            "Route to @support: " + " / ".join(["[REDACTED:EMAIL]"] * count)
                        )
                    else:
                        outcome, reason, expected = "block", "restricted_data_detected", None
                    self.assertEqual(result.outcome, outcome)
                    self.assertEqual(result.value, expected)
                    # Exact equality also rejects extra fields carrying payload data.
                    finding = {
                        "detector": "email",
                        "classification": "confidential",
                        "action": outcome,
                        "count": count,
                    }
                    self.assertEqual(
                        result.audit_summary(channel=channel),
                        {
                            "channel": channel,
                            "outcome": outcome,
                            "reason": reason,
                            "findings": [finding] if count else [],
                            "changed_values": count if outcome == "redact" else 0,
                        },
                    )

    def test_sanitized_echo_and_new_output_are_evaluated_separately(self):
        policy = _policy()
        prompt = inspect_and_transform(
            policy, _messages("Ask first@example.test"), channel="input", action="document.read"
        )
        self.assertEqual(prompt.value, _messages("Ask [REDACTED:EMAIL]"))
        echo = deepcopy(prompt.value)
        for generated, expected in (("See @support", "allow"), ("See new@example.test", "block")):
            with self.subTest(expected=expected):
                response = {"echo": deepcopy(echo), "answer": generated}
                result = inspect_and_transform(
                    policy, response, channel="output", action="document.read"
                )
                self.assertEqual(result.outcome, expected)
                self.assertEqual(result.value, response if expected == "allow" else None)
                self.assertNotIn(generated, repr(result.audit_summary(channel="output")))
