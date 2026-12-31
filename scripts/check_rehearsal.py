"""Integration exercise for the isolated PR 292 database only. No provider tokens."""
import os
from uuid import uuid4

import pytest

from test_postgres_store import TestPostgresStoreIntegration as _Fixture
from paca_service.monitor import evaluate, monitor_status
from paca_service.store import StoreError
from paca_service.data_protection import inspect_and_transform
from test_data_protection import policy


@pytest.fixture
def fixture():
    root = os.environ["PACA_REHEARSAL_SOCKET"]
    assert root.startswith("/tmp/") and root.endswith("/socket")
    for key, user in [("PACA_TEST_DATABASE_URL", "paca_runtime"), ("PACA_TEST_ADMIN_DATABASE_URL", "postgres")]:
        assert os.environ[key] == f"postgresql://{user}@/rehearsal?host={root}"
    obj = _Fixture()
    obj.setup_method()
    try:
        yield obj
    finally:
        obj.teardown_method()


def test_internal_incident_chain(fixture, monkeypatch):
    s, tenant, actor = fixture.store, fixture.tenant_id, fixture.principal_id
    other = "second-" + uuid4().hex
    app = fixture._create_approved_incident_workload()
    app_id = app["application_id"]
    def event():
        return dict(tenant_id=tenant, actor_subject=actor, request_id=str(uuid4()))
    for _ in range(5):
        s.record_audit(event_type="authorization_denied", tenant_id=tenant,
                       principal_id=actor, request_id=str(uuid4()), action="file.read",
                       resource_id=fixture.resource_id, reason_code="policy_denied",
                       details={"synthetic_test": True})
    with pytest.raises(StoreError, match="monitor_receipt_not_recorded"):
        s.evaluate_internal_security_alerts(**event(), threshold=5, window_seconds=300)
    assert s.list_security_alerts(tenant, actor, status="open") == []
    assert evaluate(s, tenant) is True
    monkeypatch.delenv("PACA_INTERNAL_MONITOR_TENANT", raising=False)
    monkeypatch.setenv("PACA_INTERNAL_MONITOR_TENANTS", f"{tenant},{other}")
    def status(t):
        receipt = s.get_governance_snapshot(t, actor)["monitor_receipt"]
        return monitor_status(t, receipt)["status"]
    assert status(tenant) == "recent"
    assert status(other) == "not_observed"
    alert, = s.list_security_alerts(tenant, actor, status="open")
    assert len(alert["evidence_event_ids"]) == 5
    aid = alert["alert_id"]
    assert s.get_security_alert(other, actor, aid) is None
    ack = s.update_security_alert(**event(), alert_id=aid, expected_version=1,
                                  new_status="acknowledged", rationale="Internal responder accepted the synthetic alert.")
    assert ack["status"] == "acknowledged"
    iid = uuid4()
    incident = s.create_security_incident(**event(), incident_id=iid, alert_id=aid,
        application_id=app_id, severity="high", title="Internal synthetic denial exercise",
        description="Verify containment, recovery checks and internal closure.", assigned_to=actor)
    assert incident["alert_id"] == aid
    assert s.get_security_incident(other, actor, iid) is None
    contained = s.contain_security_incident(**event(), incident_id=iid, expected_version=1,
                                            rationale="Suspend the synthetic workload during the exercise.")
    assert contained["status"] == "contained"
    assert s.get_ai_application(tenant, actor, app_id)["status"] == "suspended"
    # Verify continued access to a separate resource and denial to the foreign tenant.
    assert s.fetch_resource(tenant, actor, fixture.resource_id)["tenant_id"] == tenant
    assert s.fetch_resource(other, actor, fixture.resource_id) is None
    for version, status in [(2, "resolved"), (3, "closed")]:
        result = s.update_security_incident(**event(), incident_id=iid, expected_version=version,
            new_status=status, assigned_to=actor, resolution_summary="Verified suspension and tenant isolation.",
            rationale="Synthetic checks completed and reviewed inside the isolated test.")
        assert result["status"] == status
    assert s.update_security_alert(**event(), alert_id=aid, expected_version=2,
        new_status="resolved", rationale="Correlated synthetic incident is closed.")["status"] == "resolved"
    assert [e["event_type"] for e in reversed(s.list_security_incident_history(tenant, actor, iid))] == [
        "created", "contained", "resolved", "closed"]
    assert s.get_ai_application(tenant, actor, app_id)["status"] == "suspended"


@pytest.mark.parametrize("channel", ["input", "output"])
@pytest.mark.parametrize("prefix", ["Invoice", "Factura", "Rechnung", "चालान", "فاتورة", "請求書"])
@pytest.mark.parametrize("sensitive", [False, True])
def test_multilingual_context(channel, prefix, sensitive):
    # This measures ASCII identifiers embedded in multilingual context only.
    value = "reviewer@example.test" if sensitive else "document ready"
    payload = {"rows": [{"text": prefix + " " + value}]}
    result = inspect_and_transform(policy(), payload, channel=channel, action="file.read")
    if sensitive:
        assert result.outcome == "redact"
        assert result.value["rows"][0]["text"] == prefix + " [REDACTED:EMAIL]"
        assert value not in repr(result.audit_summary(channel=channel))
    else:
        assert result.value == payload


def test_two_tenant_reads_and_signed_scope(fixture):
    # Distinct resource IDs plus the colliding IDs from the SQL rehearsal.
    s = fixture.store
    second = _Fixture()
    second.setup_method()
    try:
        for own, foreign in ((fixture, second), (second, fixture)):
            assert s.fetch_resource(own.tenant_id, own.principal_id, own.resource_id)["tenant_id"] == own.tenant_id
            assert s.fetch_resource(own.tenant_id, own.principal_id, foreign.resource_id) is None
        for tenant, actor in (("alpha", "owner-a"), ("beta", "owner-b")):
            assert s.fetch_resource(tenant, actor, "same-id")["owner_id"] == actor
    finally:
        second.teardown_method()
