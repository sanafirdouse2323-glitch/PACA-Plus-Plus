"""Offline comparison of API settings against independently reviewed Auth0 values."""
from __future__ import annotations

import argparse
import json
from urllib.parse import urlsplit

from .config import Settings


def compare(settings: Settings, issuer: str, audience: str, opa_audience: str | None,
            profile: str, client_id: str | None, opa_mode: str = "oauth") -> list[str]:
    if opa_mode not in ("oauth", "mtls"):
        return ["opa_mode"]
    origin = urlsplit(issuer)
    if (origin.scheme != "https" or not origin.hostname or origin.username is not None
            or origin.password is not None or origin.path != "/" or origin.query
            or origin.fragment or not issuer.endswith("/")):
        return ["issuer_format"]
    checks = {
        "issuer": settings.jwt_issuer == issuer,
        "jwks": settings.jwt_jwks_url == issuer + ".well-known/jwks.json",
        "audience": bool(audience) and settings.jwt_audience == audience,
        "token_profile": profile in ("auth0", "rfc9068") and settings.jwt_token_profile == (
            "oidc" if profile == "auth0" else "rfc9068"
        ),
        "namespace": bool(settings.jwt_claim_namespace),
        "purpose": settings.jwt_token_use_claim == "token_use" and settings.jwt_expected_token_use == "access",
    }
    # Independently reviewed mode is explicit, never inferred from missing OAuth
    # credentials. Settings.from_env loads the configured CA and client key pair.
    cert = getattr(settings, "opa_tls_client_cert_pem_b64", None)
    key = getattr(settings, "opa_tls_client_key_pem_b64", None)
    if opa_mode == "oauth":
        checks.update({
            "opa_audience": bool(opa_audience) and opa_audience != audience
            and settings.opa_oauth_audience == opa_audience,
            "opa_client": bool(client_id) and settings.opa_oauth_client_id == client_id,
            "opa_endpoint": settings.opa_oauth_token_url == issuer + "oauth/token",
            "opa_scope": settings.opa_oauth_scope == "opa.decide",
            "opa_mtls_disabled": not (cert or key),
        })
    else:
        checks.update({
            "opa_oauth_review_inputs_absent": opa_audience is None and client_id is None,
            "opa_oauth_and_bearer_disabled": not any(
                getattr(settings, field, None) for field in (
                    "opa_bearer_token", "opa_oauth_token_url", "opa_oauth_client_id",
                    "opa_oauth_client_secret", "opa_oauth_scope", "opa_oauth_resource",
                    "opa_oauth_audience",
                )
            ),
            "opa_client_identity": bool(cert and key),
        })
    checks.update({
        "opa_tls": settings.opa_url.startswith("https://") and bool(settings.opa_tls_ca_pem),
        "application_registry": settings.enforce_ai_application_registry,
        "enterprise_policy": settings.enforce_enterprise_policy,
    })
    return [name for name, passed in checks.items() if not passed]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("issuer", "audience"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--opa-audience")
    parser.add_argument("--client-id")
    parser.add_argument("--opa-mode", choices=["oauth", "mtls"], default="oauth")
    parser.add_argument("--profile", choices=["auth0", "rfc9068"], required=True)
    args = parser.parse_args()
    try:
        failed = compare(Settings.from_env(), **vars(args))
    except (ValueError, RuntimeError, OSError):
        failed = ["configuration_invalid"]
    print(json.dumps({"check": "offline_auth0_settings", "failed": failed}))
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
