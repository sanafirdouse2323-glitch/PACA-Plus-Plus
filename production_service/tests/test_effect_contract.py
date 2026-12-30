"""Deferred validation for the authenticated downstream effect contract."""
import time

import pytest

from paca_service.effect_contract import receipt, sign_request, verify_receipt, verify_request
from paca_service.http_api_adapter import HttpAPIAdapter

KEY = b"k" * 32
EXECUTION = "7798d657-6eae-4a15-adb2-b79a347c099a"


def signed():
    return sign_request(KEY, execution=EXECUTION, tenant="tenant-a", action="records.write",
                        resource="record-a", method="POST", path="/records/record-a",
                        arguments={"value": 7}, token_expiry=int(time.time()) + 30)


def test_request_and_receipt_bind_actual_bytes():
    envelope, signature = signed()
    claims = verify_request(KEY, envelope, signature, method="POST",
                            path="/records/record-a", arguments={"value": 7})
    assert claims["tenant"] == "tenant-a"
    assert claims["execution"] == EXECUTION
    result = b'{"ok":true}'
    signed_receipt = receipt(KEY, envelope, 200, result)
    assert verify_receipt(KEY, envelope, 200, result, signed_receipt)
    assert not verify_receipt(KEY, envelope, 201, result, signed_receipt)
    assert not verify_receipt(KEY, envelope, 200, b'{}', signed_receipt)


@pytest.mark.parametrize("method,path,arguments", [
    ("DELETE", "/records/record-a", {"value": 7}),
    ("POST", "/records/record-b", {"value": 7}),
    ("POST", "/records/record-a", {"value": 8}),
])
def test_changed_request_is_rejected(method, path, arguments):
    envelope, signature = signed()
    with pytest.raises(ValueError, match="binding_mismatch"):
        verify_request(KEY, envelope, signature, method=method, path=path, arguments=arguments)


def test_expired_and_forged_envelope_is_rejected():
    envelope, signature = signed()
    with pytest.raises(ValueError, match="expired"):
        verify_request(KEY, envelope, signature, method="POST", path="/records/record-a",
                       arguments={"value": 7}, now=int(time.time()) + 31)
    with pytest.raises(ValueError, match="signature"):
        verify_request(b"d" * 32, envelope, signature, method="POST",
                       path="/records/record-a", arguments={"value": 7})


def test_ha_mutating_routes_require_receipt_contract():
    with pytest.raises(ValueError, match="requires_effect_contract"):
        HttpAPIAdapter("http://127.0.0.1:8000",
                       {"records.write": {"method": "POST", "path": "/records"}}, 1,
                       require_effect_contract=True)
