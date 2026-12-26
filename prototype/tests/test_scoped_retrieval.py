import unittest
from dataclasses import replace

from paca_mvp import (
    ContentBoundaryError, ProvenanceAuthority, ScopedProvenanceAuthority, filter_retrieval,
)


class ScopedRetrievalTests(unittest.TestCase):
    # Deliberately reuse a synthetic key and identical source labels to test scope alone.
    key = b"synthetic-retrieval-fixture-key-only"
    sources = {"kb": "trusted", "external": "untrusted"}

    def authority(self, tenant="alpha", application="search"):
        return ScopedProvenanceAuthority(
            self.key, self.sources, tenant_id=tenant, application_id=application
        )

    def test_only_the_issuing_scope_verifies_identical_documents(self):
        document = self.authority().issue("record", "kb", "synthetic content")
        self.assertTrue(self.authority().verify(document))
        for tenant, application in (
            ("beta", "search"), ("alpha", "review"), ("Alpha", "search"),
            ("search", "alpha"), ("alphas", "earch"),
        ):
            with self.subTest(tenant=tenant, application=application):
                other = self.authority(tenant, application)
                self.assertFalse(other.verify(document))
                self.assertFalse(self.authority().verify(other.issue("record", "kb", "synthetic content")))

    def test_no_fallback_between_scoped_and_unscoped_documents(self):
        legacy = ProvenanceAuthority(self.key, self.sources)
        scoped = self.authority()
        previous = legacy.issue("item", "kb", "text")
        current = scoped.issue("item", "kb", "text")
        self.assertTrue(legacy.verify(previous))
        self.assertFalse(scoped.verify(previous))
        self.assertFalse(legacy.verify(current))

    def test_invalid_or_partial_scope_is_rejected(self):
        for value in (None, False, 123, "", " ", "a/b", "a\n", "one two", "x" * 97):
            with self.subTest(value=value):
                with self.assertRaises(ContentBoundaryError):
                    self.authority(tenant=value)
                with self.assertRaises(ContentBoundaryError):
                    self.authority(application=value)
        with self.assertRaises(TypeError):
            ScopedProvenanceAuthority(self.key, self.sources, tenant_id="alpha")

    def test_explicit_untrusted_opt_in_still_requires_scope_and_integrity(self):
        authority = self.authority()
        public = authority.issue("public", "external", "example")
        foreign = self.authority("beta").issue("private", "external", "other")
        self.assertFalse(filter_retrieval([public], authority=authority).included)
        result = filter_retrieval(
            [foreign, replace(public, document_id="changed"), replace(public, content="changed"), public],
            authority=authority, allowed_trust_levels=frozenset({"untrusted"}),
            max_documents=1, max_total_characters=len(public.content),
        )
        self.assertEqual(result.included, (public,))
        self.assertEqual(result.total_characters, len(public.content))
        self.assertEqual(result.excluded, (("<invalid>", "invalid_provenance_signature"),) * 3)
