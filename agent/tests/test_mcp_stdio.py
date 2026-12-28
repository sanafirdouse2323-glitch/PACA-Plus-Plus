import io
import json
import unittest
from unittest.mock import Mock

from agent.mcp_stdio import MAX_FRAME, Session, serve
from agent.paca_client import PACARequestError


def request(method, **params):
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}


INIT = request("initialize", protocolVersion="2025-11-25", capabilities={},
               clientInfo={"name": "test", "version": "1"})
READY = {"jsonrpc": "2.0", "method": "notifications/initialized"}
CALL = request("tools/call", name="paca_read", arguments={})


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.session = Session(self.client, "approved")
        self.invoke = self.client.authorize_and_execute

    def start(self):
        self.assertIn("tools", self.session.dispatch(INIT)["result"]["capabilities"])
        self.assertIsNone(self.session.dispatch(READY))

    def test_no_calls_before_ready(self):
        self.assertIn("error", self.session.dispatch(CALL))
        self.session.dispatch(INIT)
        self.assertIn("error", self.session.dispatch(CALL))
        self.invoke.assert_not_called()

    def test_scope_and_notifications(self):
        self.start()
        for fields in ({"name": "other"}, {"name": "paca_read", "arguments": {"resource_id": "x"}},
                       {"name": "paca_read", "tenant": "x"}, {"name": "paca_read", "arguments": []}):
            self.assertIn("error", self.session.dispatch(request("tools/call", **fields)))
        self.assertIsNone(self.session.dispatch({k: v for k, v in CALL.items() if k != "id"}))
        self.invoke.assert_not_called()

    def test_only_pinned_result_is_released(self):
        self.start()
        for status, resource in [("unknown", "approved"), ("succeeded", "different")]:
            self.invoke.return_value = {"status": status, "result": {
                "resource_id": resource, "content": "private-marker"}}
            result = self.session.dispatch(CALL)["result"]
            self.assertTrue(result["isError"])
            self.assertNotIn("private-marker", str(result))
        self.invoke.side_effect = PACARequestError(403, "private-marker")
        self.assertNotIn("private-marker", str(self.session.dispatch(CALL)))
        self.assertEqual(self.invoke.call_count, 3)

    def test_transport(self):
        self.invoke.return_value = {"status": "succeeded", "result": {
            "resource_id": "approved", "content": "sample", "internal": "hidden"}}
        source = io.BytesIO(b'{"id":1,"id":2}\n' + b"".join(
            (json.dumps(obj) + "\n").encode() for obj in [INIT, READY, request("tools/list"), CALL]))
        out = io.StringIO()
        self.assertEqual(serve(self.session, source, out), 0)
        invalid, init, listing, reply = map(json.loads, out.getvalue().splitlines())
        self.assertIn("error", invalid)
        self.assertEqual(init["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(len(listing["result"]["tools"]), 1)
        self.assertNotIn("hidden", str(reply))
        self.assertIn("sample", str(reply))
        self.invoke.assert_called_once()
        self.assertEqual(self.invoke.call_args.kwargs["resource_id"], "approved")
        self.assertEqual(self.invoke.call_args.kwargs["action"], "file.read")

    def test_bounds(self):
        self.assertEqual(serve(self.session, io.BytesIO(b"a" * (MAX_FRAME + 1)), io.StringIO()), 1)
        self.invoke.assert_not_called()
