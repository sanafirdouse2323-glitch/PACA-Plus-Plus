"""Bounded tenant monitoring with local worker and database transaction coordination."""
from __future__ import annotations

import logging
import os
import re
from contextlib import contextmanager
from datetime import datetime, timedelta
from threading import Event, Thread, Timer
from uuid import uuid4

import psycopg

from .tenant_context import TenantContextError

logger = logging.getLogger("paca_service")


def evaluate(store, tenant):
    correlation = uuid4().hex
    try:
        changed = store.evaluate_internal_security_alerts(
            tenant_id=tenant, actor_subject="service:internal-alert-monitor",
            request_id=correlation, threshold=5, window_seconds=300,
        )
    except (psycopg.Error, TenantContextError, OSError, ValueError, RuntimeError):
        logger.error("internal_monitor_failed request_id=%s", correlation)
        return False
    if changed is None:
        logger.info("internal_monitor_busy request_id=%s", correlation)
        return None
    if type(changed) is not int or changed < 0:
        logger.error("internal_monitor_invalid_count request_id=%s", correlation)
        return False
    logger.info("internal_monitor_ok changed=%d request_id=%s", changed, correlation)
    return True


def checked_cycle(store, tenant):
    """Report a stalled evaluation without starting a competing database call."""
    timer = Timer(90, logger.error, args=("internal_monitor_stalled",))
    timer.daemon = True
    timer.start()
    try:
        return evaluate(store, tenant)
    finally:
        timer.cancel()


def supervised_cycle(store, tenant):
    """Keep a failed detector cycle from silently terminating the elected worker."""
    try:
        return checked_cycle(store, tenant)
    except (LookupError, TypeError, ArithmeticError, RuntimeError, OSError):
        # Never include payloads, connection details or exception text in logs.
        logger.error("internal_monitor_unexpected_failure")
        return False


def monitor_tenants():
    single = os.getenv("PACA_INTERNAL_MONITOR_TENANT", "")
    multiple = os.getenv("PACA_INTERNAL_MONITOR_TENANTS", "")
    if single and multiple:
        raise ValueError("conflicting internal monitor settings")
    tenants = multiple.split(",") if multiple else ([single] if single else [])
    if (len(tenants) > 8 or len(set(tenants)) != len(tenants)
            or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", t) for t in tenants)):
        raise ValueError("invalid internal monitor tenant")
    return tuple(tenants)


def monitor_status(tenant: str, receipt: dict | None) -> dict:
    """Separate configuration from a database-confirmed recent successful cycle."""
    configured = tenant in monitor_tenants()
    last = receipt.get("last_success_at") if isinstance(receipt, dict) else None
    observed = receipt.get("observed_at") if isinstance(receipt, dict) else None
    status = "not_configured"
    if configured:
        status = "not_observed"
        if (isinstance(last, datetime) and isinstance(observed, datetime)
                and last.tzinfo is not None and observed.tzinfo is not None):
            age = observed - last
            status = "recent" if timedelta(0) <= age <= timedelta(minutes=5) else "stale"
    return {"status": status, "configured": configured, "last_success_at": last}


def monitor_round(store, failures, stop):
    for slot, tenant in enumerate(failures):
        if stop.is_set():
            break
        outcome = supervised_cycle(store, tenant)
        if outcome is None:
            continue  # Peer is evaluating; neither success nor failure.
        if outcome:
            if failures[tenant]:
                logger.info("internal_monitor_recovered failures=%d slot=%d", failures[tenant], slot)
            failures[tenant] = 0
        else:
            failures[tenant] += 1
            if failures[tenant] == 3:
                logger.error("internal_monitor_degraded consecutive_failures=3 slot=%d", slot)


@contextmanager
def internal_monitor(store):
    tenants = monitor_tenants()
    if not tenants:
        yield
        return
    stop = Event()

    import fcntl

    def run():
        # Workers share the read-only module inode within this container.
        with open(__file__, "rb") as lease:
            while not stop.is_set():
                try:
                    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    stop.wait(10)
                    continue
                except OSError:
                    logger.error("internal_monitor_lock_failed")
                    stop.wait(60)
                    continue
                failures = dict.fromkeys(tenants, 0)
                while not stop.is_set():
                    monitor_round(store, failures, stop)
                    stop.wait(60)

    worker = Thread(target=run, name="internal-alert-monitor", daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join(timeout=10)
        if worker.is_alive():
            logger.error("internal_monitor_shutdown_timeout")
