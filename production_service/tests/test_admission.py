"""Deferred process-local load-control regression cases."""
import asyncio

from paca_service.admission import AdmissionController, AdmissionMiddleware


def test_admission_is_bounded_and_preserves_control_headroom():
    controller = AdmissionController(execution_limit=2, control_limit=1, tenant_limit=1)
    a, b, c = ({"path": "/v1/executions"} for _ in range(3))
    control = {"path": "/v1/governance/dashboard"}
    health = {"path": "/readyz"}
    assert controller.enter(a) and controller.enter(b)
    assert not controller.enter(c)
    assert controller.admit_tenant(a, "tenant-a")
    assert not controller.admit_tenant(b, "tenant-a")
    assert controller.admit_tenant(b, "tenant-b")
    assert controller.enter(control) and controller.enter(health)
    assert controller.admit_tenant(control, "tenant-a")
    for scope in (a, b, control, health):
        controller.leave(scope)
    assert not controller.tenants and not any(controller.active.values())
    assert controller.enter(c)
    controller.leave(c)


def test_overload_does_not_read_body_or_invoke_handler():
    async def run():
        controller = AdmissionController(execution_limit=1, control_limit=1, tenant_limit=1)
        occupied = {"path": "/v1/authorizations"}
        assert controller.enter(occupied)
        sent = []

        async def forbidden(*_args):
            raise AssertionError("overloaded request must not enter application")

        async def send(message):
            sent.append(message)

        middleware = AdmissionMiddleware(forbidden, controller)
        await middleware({"type": "http", "path": "/v1/authorizations"}, forbidden, send)
        assert sent[0]["status"] == 503
        controller.leave(occupied)

    asyncio.run(run())


def test_admission_releases_after_handler_exception():
    async def run():
        controller = AdmissionController(execution_limit=1, control_limit=1, tenant_limit=1)
        scope = {"type": "http", "path": "/v1/authorizations"}

        async def handler(scope, *_args):
            assert controller.admit_tenant(scope, "tenant")
            raise RuntimeError("fixture")

        middleware = AdmissionMiddleware(handler, controller)
        try:
            await middleware(scope, None, None)
        except RuntimeError:
            pass
        else:
            raise AssertionError("expected handler error")
        assert not controller.tenants and not any(controller.active.values())

    asyncio.run(run())
