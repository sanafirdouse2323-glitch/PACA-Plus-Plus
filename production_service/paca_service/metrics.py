from __future__ import annotations

import os

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    REGISTRY,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
    multiprocess,
)

_REQUESTS = Counter(
    "paca_http_requests",
    "Completed PACA HTTP requests.",
    ("method", "route", "status"),
)
_DURATION = Histogram(
    "paca_http_request_duration_seconds",
    "PACA HTTP request duration in seconds.",
    ("method", "route"),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, float("inf")),
)
_ADMISSION_REJECTIONS = Counter(
    "paca_admission_rejections", "Requests rejected by local overload control.",
    ("lane", "reason"),
)
_DB_TRANSACTION = Histogram(
    "paca_database_transaction_duration_seconds",
    "Total database transaction time including pool wait and HA acknowledgement.",
    ("profile", "outcome"),
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, float("inf")),
)
_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


def observe_http_request(method: str, route: str, status: int, duration_ms: float) -> None:
    """Record low-cardinality request metrics without identity or raw-path labels."""
    safe_method = method if method in _ALLOWED_METHODS else "OTHER"
    safe_route = route if route and route != "unmatched" else "unmatched"
    safe_status = str(status) if 100 <= status <= 599 else "unknown"
    _REQUESTS.labels(safe_method, safe_route, safe_status).inc()
    _DURATION.labels(safe_method, safe_route).observe(max(0.0, duration_ms) / 1000.0)


def observe_admission_rejection(lane: str, reason: str) -> None:
    try:
        _ADMISSION_REJECTIONS.labels(lane, reason).inc()
    except (OSError, ValueError, RuntimeError):
        # Telemetry failure must not defeat overload rejection.
        pass


def observe_database_transaction(profile: str, outcome: str, duration: float) -> None:
    try:
        _DB_TRANSACTION.labels(profile, outcome).observe(max(0.0, duration))
    except (OSError, ValueError, RuntimeError):
        # Do not turn a committed operation into an ambiguous result because metrics fail.
        pass


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Render metrics, aggregating worker files when multiprocess mode is enabled."""
    if os.environ.get("PROMETHEUS_MULTIPROC_DIR"):
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)
    else:
        registry = REGISTRY
    return generate_latest(registry), CONTENT_TYPE_LATEST
