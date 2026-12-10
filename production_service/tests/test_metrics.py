from __future__ import annotations

from paca_service.metrics import observe_http_request, render_prometheus_metrics


def test_prometheus_metrics_use_bounded_method_route_and_status_labels():
    observe_http_request("GET", "/v1/executions/{execution_id}", 200, 12.5)
    observe_http_request("GET", "/v1/executions/{execution_id}", 404, 4.0)
    observe_http_request("TRACE-UNEXPECTED", "unmatched", 500, 0.5)

    body, content_type = render_prometheus_metrics()
    output = body.decode("utf-8")

    assert "text/plain" in content_type
    assert "paca_http_requests_total" in output
    assert "paca_http_request_duration_seconds" in output
    assert 'route="/v1/executions/{execution_id}"' in output
    assert 'method="OTHER"' in output
    assert 'status="500"' in output
    assert "/v1/executions/real-customer-id" not in output
