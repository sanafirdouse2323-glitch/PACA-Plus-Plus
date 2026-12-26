import json
import sys
import unittest
from io import StringIO
from types import SimpleNamespace
from unittest.mock import patch

from paca_service.auth0_preflight import compare, main


class IdentityPreflightTests(unittest.TestCase):
    def setUp(self):
        issuer = "https://example.test/"
        self.args = {
            "issuer": issuer, "audience": "gateway", "opa_audience": "policy",
            "profile": "auth0", "client_id": "decision",
        }
        self.settings = SimpleNamespace(
            jwt_issuer=issuer, jwt_jwks_url=issuer + ".well-known/jwks.json",
            jwt_audience="gateway", jwt_token_profile="oidc", jwt_claim_namespace="https://claims.test",
            jwt_token_use_claim="token_use", jwt_expected_token_use="access",
            opa_oauth_audience="policy", opa_oauth_client_id="decision",
            opa_oauth_token_url=issuer + "oauth/token", opa_oauth_scope="opa.decide",
            opa_url="https://opa.test", opa_tls_ca_pem="fixture",
            enforce_ai_application_registry=True, enforce_enterprise_policy=True,
        )

    def test_both_profiles_and_drift(self):
        self.assertEqual(compare(self.settings, **self.args), [])
        self.args["profile"] = "rfc9068"
        self.assertEqual(compare(self.settings, **self.args), ["token_profile"])
        self.settings.jwt_token_profile = "rfc9068"
        self.assertEqual(compare(self.settings, **self.args), [])
        self.settings.opa_oauth_scope = "opa.decide write"
        self.settings.enforce_enterprise_policy = False
        self.settings.opa_oauth_audience = "gateway"
        self.assertEqual(compare(self.settings, **self.args),
                         ["opa_audience", "opa_scope", "enterprise_policy"])

    def test_explicit_mtls_mode_checks_internal_boundary_without_oauth(self):
        self.settings.opa_oauth_audience = None
        self.settings.opa_oauth_client_id = None
        self.settings.opa_oauth_token_url = None
        self.settings.opa_oauth_scope = None
        self.settings.opa_tls_client_cert_pem_b64 = "synthetic-cert"
        self.settings.opa_tls_client_key_pem_b64 = "synthetic-key"
        self.args.update(opa_mode="mtls", opa_audience=None, client_id=None)
        self.assertEqual(compare(self.settings, **self.args), [])
        # No silent switch to mTLS: default OAuth still fails.
        self.assertIn("opa_audience", compare(self.settings, **{**self.args, "opa_mode": "oauth"}))
        self.settings.opa_tls_client_key_pem_b64 = None
        self.settings.opa_bearer_token = "synthetic-bearer"
        self.args["client_id"] = "unexpected"
        self.assertEqual(compare(self.settings, **self.args), [
            "opa_oauth_review_inputs_absent", "opa_oauth_and_bearer_disabled", "opa_client_identity"
        ])

    def test_errors_do_not_print_settings(self):
        argv = ["check"]
        for key, value in self.args.items():
            argv.extend(["--" + key.replace("_", "-"), value])
        with patch.object(sys, "argv", argv), patch("sys.stdout", new_callable=StringIO) as out:
            with patch("paca_service.auth0_preflight.Settings.from_env",
                       side_effect=ValueError("private-marker")):
                self.assertEqual(main(), 1)
            self.assertNotIn("private-marker", out.getvalue())
            self.assertEqual(json.loads(out.getvalue())["failed"], ["configuration_invalid"])
