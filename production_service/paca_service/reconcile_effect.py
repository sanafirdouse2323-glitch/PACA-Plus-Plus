"""Operator-only, non-mutating verification of a committed upstream receipt.

Not an execution retry or a gateway ledger writer. A non-200 response,
unavailable proof or missing row is always inconclusive.
"""
from __future__ import annotations

import argparse
import json
import re
import ssl
import time
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from .effect_contract import MAX_TTL, sign_lookup, verify_lookup_proof
from .ha_authority import _protected_file
from .http_transport import decode_strict_json, isolate_client_session, read_identity_body, stateless_stream


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def reconcile(*, origin, ca_file, credential_file, execution, tenant):
    parts = urlsplit(origin)
    _require(parts.scheme == "https" and parts.hostname and parts.path in ("", "/")
             and not any((parts.username, parts.password, parts.query, parts.fragment)),
             "effect_reconciliation_origin_invalid")
    _require(str(UUID(execution)) == execution and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}", tenant),
             "effect_reconciliation_identity_invalid")
    raw = decode_strict_json(_protected_file(credential_file, secret=True))
    _require(type(raw) is dict and set(raw) == {"lookup_key_hex", "lookup_bearer_hex"}
             and all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
                     for value in raw.values())
             and raw["lookup_key_hex"] != raw["lookup_bearer_hex"],
             "effect_reconciliation_credentials_invalid")
    key = bytes.fromhex(raw["lookup_key_hex"])
    # The dedicated read-only credential file contains no mutation secret.
    _protected_file(ca_file)
    context = ssl.create_default_context(cafile=ca_file)
    now = time.monotonic()
    envelope, signature = sign_lookup(key, execution=execution, tenant=tenant)
    headers = {"Accept": "application/json", "Authorization": "Bearer " + raw["lookup_bearer_hex"],
               "X-PACA-Execution-ID": execution, "X-PACA-Tenant-ID": tenant,
               "X-PACA-Effect-Envelope": envelope, "X-PACA-Effect-Signature": signature}
    with httpx.Client(verify=context, trust_env=False, follow_redirects=False,
                      timeout=httpx.Timeout(10.0)) as client:
        isolate_client_session(client)
        with stateless_stream(client, "GET", origin.rstrip("/") + "/v1/paca/receipts/" + execution,
                              headers=headers) as response:
            _require(response.status_code == 200, "effect_reconciliation_inconclusive")
            body = read_identity_body(response, 4096)
            signatures = response.headers.get_list("X-PACA-Effect-Lookup-Proof")
            _require(time.monotonic() - now < MAX_TTL and len(signatures) == 1
                     and verify_lookup_proof(key, envelope, body, signatures[0]),
                     "effect_reconciliation_proof_invalid")
    data = decode_strict_json(body)
    _require(type(data) is dict and set(data) == {
        "v", "execution_id", "tenant_id", "state", "request_digest", "status_code",
    } and type(data["v"]) is int and data["v"] == 1
             and data["execution_id"] == execution and data["tenant_id"] == tenant
             and data["state"] == "committed" and isinstance(data["request_digest"], str)
             and re.fullmatch(r"[0-9a-f]{64}", data["request_digest"])
             and type(data["status_code"]) is int and 200 <= data["status_code"] < 300,
             "effect_reconciliation_proof_body_invalid")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--ca-file", required=True)
    parser.add_argument("--credential-file", required=True)
    parser.add_argument("--execution", required=True)
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    try:
        data = reconcile(origin=args.origin, ca_file=args.ca_file, credential_file=args.credential_file,
                         execution=args.execution, tenant=args.tenant)
    except Exception:
        # No DSNs, tokens, upstream diagnostics, content or request bodies.
        raise SystemExit("PACA_EFFECT_RECONCILIATION_INCONCLUSIVE; DO NOT RETRY") from None
    print(json.dumps({"verified": True, "retry_safe": False, "gateway_ledger_changed": False,
                      "evidence": data}, sort_keys=True))


if __name__ == "__main__":
    main()
