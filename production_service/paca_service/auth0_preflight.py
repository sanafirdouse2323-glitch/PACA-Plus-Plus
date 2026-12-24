"""Offline comparison of API settings against independently reviewed Auth0 values."""
from __future__ import annotations

import argparse
import json
from urllib.parse import urlsplit

from .config import Settings


def compare(settings: Settings, issuer: str, audience: str, opa_audience: str,
            profile: str, client_id: str) -> list[str]:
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
        "opa_audience": bool(opa_audience) and opa_audience != audience
        and settings.opa_oauth_audience == opa_audience,
        "opa_client": bool(client_id) and settings.opa_oauth_client_id == client_id,
        "opa_endpoint": settings.opa_oauth_token_url == issuer + "oauth/token",
        "opa_scope": settings.opa_oauth_scope == "opa.decide",
        "opa_tls": settings.opa_url.startswith("https://") and bool(settings.opa_tls_ca_pem),
        "application_registry": settings.enforce_ai_application_registry,
        "enterprise_policy": settings.enforce_enterprise_policy,
    }
    return [name for name, passed in checks.items() if not passed]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("issuer", "audience", "opa-audience", "client-id"):
        parser.add_argument("--" + option, required=True)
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
