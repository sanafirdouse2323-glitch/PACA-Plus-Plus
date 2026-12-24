import json
import unittest
from io import BytesIO, StringIO

from paca_service.siem import MAX_LINE, convert, project


class SecurityFeedTests(unittest.TestCase):
    def setUp(self):
        self.event = {
            "schema_version": 1, "event_id": 42, "tenant_id": "tenant-a",
            "occurred_at": "2026-12-24T05:30:00+05:30", "event_type": "execution_rejected",
            "details": {"raw": "sensitive"}, "principal_id": "private",
            "resource_id": "hidden", "reason_code": "internal",
        }

    def test_exact_projection(self):
        output = StringIO()
        raw = (json.dumps(self.event) + "\n").encode()
        self.assertEqual(convert(BytesIO(raw), output, "tenant-a"), 1)
        self.assertEqual(json.loads(output.getvalue()), {
            "@timestamp": "2026-12-24T00:00:00+00:00",
            "event": {"id": "42", "dataset": "paca.audit", "action": "execution_rejected"},
        })

    def test_unknown_types_do_not_pass_through(self):
        self.event["event_type"] = "private"
        self.assertEqual(project(self.event, "tenant-a")["event"]["action"], "unclassified")

    def test_scope_and_schema(self):
        for key, value in (("tenant_id", "tenant-b"), ("event_id", True), ("event_id", 0),
                           ("occurred_at", "2026-01-01"), ("schema_version", True),
                           ("event_type", None), ("schema_version", 2)):
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                project({**self.event, key: value}, "tenant-a")

    def test_invalid_input(self):
        for raw in (b"", b"{}", b'{"id":1,"id":2}', b"x" * (MAX_LINE + 1), b"NaN", b"[]"):
            with self.assertRaises(ValueError):
                convert(BytesIO(raw), StringIO(), "tenant-a")
