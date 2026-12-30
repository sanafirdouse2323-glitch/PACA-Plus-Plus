"""Deferred digest-domain and migration-plan regression cases."""
import pytest

from agent import ledger_integrity as integrity


def test_ledger_scope_distinguishes_databases_and_operation_coordinates():
    key = ("a" * 64, "b" * 64)
    assert integrity.scope("ledger_one", key) != integrity.scope("ledger_two", key)
    assert integrity.scope("ledger_one", key) != integrity.scope("ledger_one", tuple(reversed(key)))
    assert integrity.scope("ledger_one", key) != integrity.ready_scope("ledger_one")


def test_reviewed_manifest_is_ordered_domain_bound_and_complete():
    manifest = {"version": 1, "anchor_id": "d" * 64, "database": "ledger",
                "records": [["a" * 64, "b" * 64, "c" * 64]]}
    digest = integrity.manifest_digest(manifest)
    assert digest != integrity.manifest_digest({**manifest, "records": []})
    assert digest != integrity.manifest_digest({**manifest, "anchor_id": "e" * 64})
    with pytest.raises(integrity.LedgerIntegrityError, match="order_invalid"):
        integrity.manifest_digest({**manifest, "records": manifest["records"] * 2})
