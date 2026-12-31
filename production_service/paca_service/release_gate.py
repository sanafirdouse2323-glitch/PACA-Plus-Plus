"""PACA++ prototype release gate. Never switch traffic or edit policy here."""
from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from psycopg.errors import InsufficientPrivilege

from .inventory import inventories, restriction
from .invoice_binding import INFERENCE_POLICY
from .opa import PolicyEngineUnavailable
from .security import canonical_digest


def wait_for_policy(opa, seconds=45):
    """Retry only transient unavailability or old OPA during a coordinated rollout."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            opa.health()
            return
        except PolicyEngineUnavailable as exc:
            if str(exc) not in {"opa_unavailable", "opa_http_503", "opa_policy_revision_mismatch"}:
                raise
            if time.monotonic() + 3 >= deadline:
                raise
            time.sleep(3)


def check_decisions(opa):
    principal = {"id": "synthetic-reader", "tenant_id": "paca-check-a", "roles": [],
                 "scopes": ["document:read"], "tools": []}
    tags = {"department_id": "finance", "data_scopes": ["internal"]}
    resource = {"id": "synthetic-document", "kind": "document", "status": "active",
                "tenant_id": "paca-check-a", "owner_id": principal["id"], "attributes": tags}
    p = {"principal": principal, "resource": resource, "workload": tags,
         "enterprise_policy": {"definition": {"allowed_actions": ["document.read"]}},
         "action": "document.read", "arguments": {}}
    definition = {
        "schema_version": 1, "allowed_actions": ["invoice.classify"],
        "data_protection": [
            {"detector": n, "input_action": "block", "output_action": "block"}
            for n in ("email", "phone", "payment_card", "credential", "pan",
                      "iban", "ssn", "cloud_key", "private_key")
        ],
    }
    if canonical_digest(definition) != INFERENCE_POLICY:
        raise RuntimeError("invoice fixture drift")
    q = dict(p, action="invoice.classify", resource=dict(resource, id="invoice-features-v1"),
             principal=dict(principal, scopes=["document:read", "invoice:classify"]),
             workload=dict(tags, status="approved", provider="synthetic",
                           model="invoice-fixture-v1", environment="demo"),
             enterprise_policy={"definition": definition, "definition_digest": INFERENCE_POLICY})
    g = {"channel": "governance", "action": "governance.report.export",
         "principal": {"id": "probe", "tenant_id": "paca-check-a", "roles": ["auditor"]},
         "resource": {"kind": "governance_report", "tenant_id": "paca-check-a", "status": "active"},
         "arguments": {"format": "csv", "limit": 10}}
    groups = [
        ("PACA_SYNTHETIC_OPA", 1, [
            p, dict(p, resource=dict(resource, tenant_id="paca-check-b")),
            dict(p, principal=dict(principal, scopes=[])),
            dict(p, workload=dict(tags, department_id="sales")),
            dict(p, enterprise_policy={"definition": {"allowed_actions": []}}),
        ]),
        ("PACA_INVOICE_OPA", 1, [
            q, dict(q, principal=principal),
            dict(q, resource=dict(q["resource"], tenant_id="paca-check-b")),
            dict(q, workload=dict(q["workload"], status="pending")),
            dict(q, enterprise_policy=p["enterprise_policy"]),
            dict(q, arguments={"features": [1, 1, 0]}), dict(q, action="document.read"),
        ]),
        ("PACA_EXPORT_POLICY", 2, [
            g, dict(g, arguments={"format": "json", "limit": 100}),
            dict(g, principal=dict(g["principal"], roles=[])),
            dict(g, resource=dict(g["resource"], tenant_id="paca-check-b")),
            dict(g, channel="execution"), dict(g, arguments={"format": "csv", "limit": 251}),
        ]),
    ]
    for name, count, cases in groups:
        outcomes = [opa.evaluate(case).allowed for case in cases]
        if any(value is not (index < count) for index, value in enumerate(outcomes)):
            raise RuntimeError(name + " mismatch")
        print(name, outcomes, flush=True)
    print("PACA_OPA_DENY_OK", flush=True)


def check_isolation(store):
    insert = ("INSERT INTO public.audit_events(tenant_id,principal_id,event_type,request_id) "
              "VALUES (%s,%s,%s,%s)")
    query = "SELECT 1 FROM public.audit_events WHERE request_id=%s"
    tenants = ("paca-check-a", "paca-check-b")
    actors = (uuid4().hex, uuid4().hex)
    with store.pool.connection() as conn, conn.transaction(force_rollback=True):
        for tenant, actor in zip(tenants, actors, strict=True):
            store._set_tenant_context(conn, tenant, actor)
            conn.execute(insert, (tenant, actor, "synthetic_isolation_check", actor))
        for i, tenant in enumerate(tenants):
            actor = actors[i]
            store._set_tenant_context(conn, tenant, actor)
            if (not conn.execute(query, (actor,)).fetchone()
                    or conn.execute(query, (actors[1 - i],)).fetchone()):
                raise RuntimeError("read isolation failed")
            try:
                with conn.transaction(force_rollback=True):
                    conn.execute(insert, (tenants[1 - i], actor, "synthetic_isolation_check", uuid4().hex))
            except InsufficientPrivilege:
                pass
            else:
                raise RuntimeError("write isolation failed")
    print("PACA_CROSS_TENANT_AUDIT_WRITE_DENIED", flush=True)
    with store.pool.connection() as conn, conn.transaction(force_rollback=True):
        for tenant, actor in zip(tenants, actors, strict=True):
            store._set_tenant_context(conn, tenant, actor)
            if conn.execute(query, (actor,)).fetchone():
                raise RuntimeError("rollback failed")
    print("PACA_TWO_WAY_TENANT_ROLLBACK_OK", flush=True)
    print("PACA_ROLLBACK_ISOLATION_OK", flush=True)


def check_monitor_receipts(store):
    """Exercise the actual runtime grants without persisting a monitor heartbeat."""
    tenant = "probe-" + uuid4().hex
    monitor = "service:internal-alert-monitor"
    read = "SELECT public.paca_monitor_receipt(%s) AS observed"
    write = "SELECT public.paca_record_monitor_success(%s) AS accepted"

    with store.pool.connection() as conn, conn.transaction(force_rollback=True):
        conn.execute("SET LOCAL statement_timeout = '10s'")
        conn.execute("SET LOCAL lock_timeout = '2s'")
        store._set_tenant_context(conn, tenant, "probe-operator")
        if conn.execute(write, (tenant,)).fetchone()["accepted"] is not False:
            raise RuntimeError("non-monitor receipt write accepted")
        if conn.execute(read, (tenant,)).fetchone()["observed"] is not None:
            raise RuntimeError("unexpected monitor receipt")
        store._set_tenant_context(conn, tenant, monitor)
        if conn.execute(write, (tenant,)).fetchone()["accepted"] is not True:
            raise RuntimeError("monitor receipt write failed")
        if conn.execute(read, (tenant,)).fetchone()["observed"] is None:
            raise RuntimeError("monitor receipt missing")
        store._set_tenant_context(conn, "other-" + uuid4().hex, monitor)
        if conn.execute(read, (tenant,)).fetchone()["observed"] is not None:
            raise RuntimeError("foreign monitor receipt visible")
        if conn.execute(write, (tenant,)).fetchone()["accepted"] is not False:
            raise RuntimeError("foreign monitor receipt write accepted")

    with store.pool.connection() as conn, conn.transaction(force_rollback=True):
        conn.execute("SET LOCAL statement_timeout = '10s'")
        store._set_tenant_context(conn, tenant, monitor)
        if conn.execute(read, (tenant,)).fetchone()["observed"] is not None:
            raise RuntimeError("monitor receipt rollback failed")
    print("PACA_MONITOR_RECEIPT_ROLLBACK_OK", flush=True)


def run(settings, opa, store):
    if not settings.enforce_ai_application_registry or not settings.enforce_enterprise_policy:
        raise RuntimeError("enforcement required")
    declared = inventories()
    if not declared or not all(item._signed for item in declared):
        raise RuntimeError("signed inventory required")
    for inventory in declared:
        for entry in inventory.entries:
            if entry.expires <= datetime.now(UTC) + timedelta(days=1):
                raise RuntimeError("inventory renewal due")
            candidate = entry.model_dump(mode="json")
            if (restriction(inventory.tenant, dict(candidate, provider="invalid-provider-probe"),
                            {"classification": "internal"}) is None
                    or restriction(inventory.tenant, candidate, {}) is None):
                raise RuntimeError("component boundary failed")
    print("PACA_CONFIG_OK True True", flush=True)
    print("PACA_COMPONENT_BOUNDARIES_OK", flush=True)
    wait_for_policy(opa)
    check_decisions(opa)
    store.ping()
    if settings.dpop_public_origin or settings.shared_revocation_enabled:
        store.identity_controls_ready(dpop_enabled=bool(settings.dpop_public_origin),
                                      revocation_enabled=settings.shared_revocation_enabled)
    store.get_governance_snapshot("__paca_readiness__", "__paca_readiness__", limit=1)
    print("PACA_SNAPSHOT_OK", flush=True)
    check_isolation(store)
    check_monitor_receipts(store)
    print("PACA_TENANT_CONTEXT_OK", flush=True)


def main():
    from .bootstrap import opa, settings, store

    try:
        store.open()
        run(settings, opa, store)
    finally:
        store.close()
        opa.close()


if __name__ == "__main__":
    main()
