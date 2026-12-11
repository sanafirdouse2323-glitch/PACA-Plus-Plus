from __future__ import annotations

from pathlib import Path
import re


def test_nginx_access_log_does_not_record_raw_request_targets():
    config_path = Path(__file__).parents[1] / "ingress" / "nginx-paca.conf"
    config = config_path.read_text(encoding="utf-8")
    match = re.search(r"log_format\s+paca_edge\s+(.*?);", config, flags=re.DOTALL)
    assert match is not None
    log_format = match.group(1)
    forbidden_variables = ("$request", "$request_uri", "$uri", "$args")
    assert not any(variable in log_format for variable in forbidden_variables)
    assert "$request_method" in log_format
    assert "$status" in log_format
    assert "$upstream_http_x_request_id" in log_format
