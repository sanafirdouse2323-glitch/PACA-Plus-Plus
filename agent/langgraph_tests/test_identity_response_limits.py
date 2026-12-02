from __future__ import annotations

import unittest

from agent.security_harness.production_agent_probe import (
    MAX_IDENTITY_RESPONSE_BYTES,
    _read_json_response,
)


class FakeResponse:
    def __init__(self, body: bytes) -> None:
        self.body = body
        self.requested = []

    def read(self, size: int = -1) -> bytes:
        self.requested.append(size)
        return self.body[:size]


class IdentityResponseLimitTests(unittest.TestCase):
    def test_reads_valid_json_with_a_bounded_request(self) -> None:
        response = FakeResponse(b'{"access_token":"test-token"}')

        payload = _read_json_response(response)

        self.assertEqual(payload, {"access_token": "test-token"})
        self.assertEqual(response.requested, [MAX_IDENTITY_RESPONSE_BYTES + 1])

    def test_rejects_oversized_json_response(self) -> None:
        response = FakeResponse(b" " * (MAX_IDENTITY_RESPONSE_BYTES + 1))

        with self.assertRaisesRegex(ValueError, "exceeded 1 MiB"):
            _read_json_response(response)

        self.assertEqual(response.requested, [MAX_IDENTITY_RESPONSE_BYTES + 1])

    def test_rejects_non_object_json_response(self) -> None:
        response = FakeResponse(b"[]")

        with self.assertRaisesRegex(ValueError, "must be a JSON object"):
            _read_json_response(response)


if __name__ == "__main__":
    unittest.main()
