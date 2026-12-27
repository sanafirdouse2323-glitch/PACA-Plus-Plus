"""Synthetic regression cases for overlapping financial-data detectors."""

from unittest import TestCase

from paca_service.data_protection import inspect_and_transform


def _policy(card_action: str, *, include_iban: bool) -> dict:
    actions = {
        "email": "allow",
        "phone": "allow",
        "payment_card": card_action,
        "credential": "block",
        "pan": "block",
    }
    if include_iban:
        actions["iban"] = "redact"
    return {
        "allowed_actions": ["file.read"],
        "data_protection": [
            {"detector": name, "input_action": action, "output_action": action}
            for name, action in actions.items()
        ],
    }


# Public payment test number, not an actual account. XX is a fictional
# country code; these deliberately shaped strings are synthetic fixtures.
_CARD = "4111 1111 1111 1111"
_INVALID_IBAN_SHAPE = f"XX00 TEST {_CARD}"
_VALID_CHECKSUM_SHAPE = f"XX06 TEST {_CARD}"


class TestFinancialDetectorPrecedence(TestCase):
    def test_invalid_iban_shape_cannot_hide_card_policy(self):
        for channel in ("input", "output"):
            for include_iban in (False, True):
                for action in ("block", "redact"):
                    with self.subTest(
                        channel=channel, include_iban=include_iban, action=action
                    ):
                        payload = {"body": _INVALID_IBAN_SHAPE}
                        result = inspect_and_transform(
                            _policy(action, include_iban=include_iban),
                            payload,
                            channel=channel,
                            action="file.read",
                        )
                        self.assertEqual(result.outcome, action)
                        self.assertEqual(payload["body"], _INVALID_IBAN_SHAPE)
                        self.assertTrue(any(
                            item["detector"] == "payment_card" and item["action"] == action
                            for item in result.findings
                        ))
                        self.assertFalse(any(
                            item["detector"] == "iban" for item in result.findings
                        ))
                        if action == "block":
                            self.assertIsNone(result.value)
                        else:
                            self.assertEqual(
                                result.value, {"body": "XX00 TEST [REDACTED:PAYMENT_CARD]"}
                            )
                        self.assertNotIn(_CARD, repr(result.audit_summary(channel=channel)))

    def test_checksum_valid_shape_cannot_hide_stricter_card_block(self):
        for channel in ("input", "output"):
            for include_iban in (False, True):
                with self.subTest(channel=channel, include_iban=include_iban):
                    result = inspect_and_transform(
                        _policy("block", include_iban=include_iban),
                        {"body": _VALID_CHECKSUM_SHAPE},
                        channel=channel,
                        action="file.read",
                    )
                    self.assertEqual(result.outcome, "block")
                    self.assertIsNone(result.value)
                    detectors = {item["detector"] for item in result.findings}
                    self.assertIn("payment_card", detectors)
                    self.assertEqual("iban" in detectors, include_iban)

    def test_overlapping_financial_redaction_covers_full_span(self):
        for channel in ("input", "output"):
            with self.subTest(channel=channel):
                result = inspect_and_transform(
                    _policy("redact", include_iban=True),
                    {"body": _VALID_CHECKSUM_SHAPE},
                    channel=channel,
                    action="file.read",
                )
                self.assertEqual(result.outcome, "redact")
                self.assertEqual(result.value, {"body": "[REDACTED:PAYMENT_CARD]"})
                self.assertEqual(result.changed_values, 1)
                self.assertEqual(
                    {item["detector"] for item in result.findings}, {"iban", "payment_card"}
                )

    def test_iban_without_card_match_retains_existing_policy_semantics(self):
        fixture = "GB82 WEST 1234 5698 7654 32"
        for channel in ("input", "output"):
            for include_iban in (False, True):
                with self.subTest(channel=channel, include_iban=include_iban):
                    result = inspect_and_transform(
                        _policy("block", include_iban=include_iban),
                        {"body": fixture},
                        channel=channel,
                        action="file.read",
                    )
                    self.assertEqual(result.outcome, "redact" if include_iban else "allow")
                    self.assertNotIn(
                        "payment_card", {item["detector"] for item in result.findings}
                    )
