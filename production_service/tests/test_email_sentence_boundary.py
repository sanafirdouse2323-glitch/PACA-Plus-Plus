"""Synthetic prose fixtures for input and output email protection."""

from unittest import TestCase

from paca_service.data_protection import inspect_and_transform


def _inspect(message, channel, email_action):
    policy = {
        "allowed_actions": ["document.read"],
        "data_protection": [
            {"detector": name, "input_action": action, "output_action": action}
            for name, action in (
                ("email", email_action), ("phone", "block"), ("credential", "block"),
                ("payment_card", "block"), ("pan", "block"),
            )
        ],
    }
    return inspect_and_transform(
        policy, {"message": message}, channel=channel, action="document.read"
    )


class EmailSentenceBoundaryTest(TestCase):
    def test_terminal_period_preserves_punctuation_and_policy(self):
        for channel in ("input", "output"):
            for suffix in (".", ". Next sentence.", '."', "...", "…", "．"):
                with self.subTest(channel=channel, suffix=suffix):
                    address = "person+tag@team.example.test"
                    source = f"Contact {address}{suffix}"
                    result = _inspect(source, channel, "redact")
                    self.assertEqual(result.outcome, "redact")
                    self.assertEqual(result.value, {"message": f"Contact [REDACTED:EMAIL]{suffix}"})
                    self.assertEqual(result.changed_values, 1)
                    self.assertNotIn(address, repr(result.audit_summary(channel=channel)))
                    blocked = _inspect(source, channel, "block")
                    self.assertTrue(blocked.blocked)
                    self.assertIsNone(blocked.value)
                    self.assertEqual(_inspect(source, channel, "allow").value, {"message": source})

    def test_multiple_addresses_and_invisible_characters(self):
        result = _inspect("Ask first@example.test. Copy sec\u200bond@example.test.", "output", "redact")
        self.assertEqual(result.value, {"message": "Ask [REDACTED:EMAIL]. Copy [REDACTED:EMAIL]."})
        self.assertEqual(result.changed_values, 2)

    def test_no_partial_match_inside_longer_token(self):
        for suffix in (".x", ".123", ".test_1", "..x", ".-draft"):
            with self.subTest(suffix=suffix):
                source = f"person@example.test{suffix}"
                result = _inspect(source, "input", "redact")
                self.assertEqual(result.outcome, "allow")
                self.assertEqual(result.value, {"message": source})
