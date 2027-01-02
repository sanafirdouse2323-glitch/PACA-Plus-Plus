from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID

from paca_service import registry_retrieval as retrieval
from paca_service.adapter_base import EffectRejected, EffectRequest
from paca_service.auth import Principal


class InferenceReleaseRecheckTests(TestCase):
    def test_authorized_score_is_released_once(self):
        self.check_release(revoke=False)

    def test_revocation_after_scoring_withholds_result(self):
        self.check_release(revoke=True)

    def check_release(self, *, revoke):
        principal = Principal(subject="alice", tenant_id="tenant-a", roles=(), scopes=(), tools=())
        digest = "a" * 64
        context = {
            "workload": {"application_id": str(UUID(int=1)), "provider": "test",
                             "model": "fixture", "environment": "offline"},
            "enterprise_policy": {"definition": {}, "definition_digest": "digest"},
            "resource": {"tenant_id": principal.tenant_id, "id": "resource-a",
                             "attributes": {"document_sha256": digest, "classification": "internal"}},
        }
        request = EffectRequest("test", principal, "invoice.classify", "resource-a", {}, context)
        with TemporaryDirectory() as root, ExitStack() as stack:
            (Path(root) / digest).write_bytes(b"fixture")
            stack.enter_context(patch.object(retrieval, "inventories", return_value=[
                SimpleNamespace(_signed=True),
            ]))
            stack.enter_context(patch.object(retrieval, "validate_policy_definition", return_value={}))
            stack.enter_context(patch.object(retrieval, "policy_definition_digest", return_value="digest"))
            adapter = retrieval.RegistryRetrievalAdapter(Path(root), Mock(), Mock())
            adapter.opa.evaluate.return_value = SimpleNamespace(allowed=True)
            adapter.context = Mock()
            adapter.context.build.return_value = context

            def read(raw, **kwargs):
                self.assertEqual(raw, b"fixture")
                allowed = kwargs["authorize"](
                    kwargs["tenant"], kwargs["application_id"], kwargs["subject"],
                    kwargs["ref"], "internal", digest,
                )
                if not allowed:
                    raise PermissionError("retrieval_denied")
                return {"fixture": True}

            def score(*args):
                if revoke:
                    adapter.context.build.side_effect = PermissionError("workload_revoked")
                return {"label": "fixture"}

            release = stack.enter_context(patch.object(retrieval, "release_document", side_effect=read))
            classify = stack.enter_context(patch.object(retrieval, "classify_invoice", side_effect=score))
            if revoke:
                with self.assertRaises(EffectRejected) as error:
                    adapter.execute(request)
                self.assertEqual((error.exception.code, error.exception.status_code), ("retrieval_denied", 403))
            else:
                self.assertEqual(adapter.execute(request), {"label": "fixture"})
            classify.assert_called_once()
            self.assertEqual(release.call_count, 2)
            self.assertEqual(adapter.context.build.call_count, 2)
