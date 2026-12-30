from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from paca_service.config import ConfigurationError, Settings


def base_env(**overrides: str) -> dict[str, str]:
    env = {
        "PACA_DATABASE_URL": "postgresql://paca_runtime:secret@database:5432/paca",
        "PACA_TENANT_CONTEXT_HMAC_KEY": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "PACA_TENANT_CONTEXT_KEY_ID": "v1",
        "PACA_OPA_URL": "http://opa:8181",
        "PACA_EXPECTED_POLICY_REVISION": "sha256:dc455a493699ee658bb49e7123619b8d3c5e8cc7ed71dde06f8d2fd7eeacf2fd",
        "PACA_JWT_ISSUER": "https://identity.example.org/",
        "PACA_JWT_AUDIENCE": "paca-api",
        "PACA_JWT_JWKS_URL": "https://identity.example.org/.well-known/jwks.json",
        "PACA_API_ROUTES_JSON": "{}",
    }
    env.update(overrides)
    return env



def make_ca_certificate_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PACA test CA")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_ai_application_registry_enforcement_defaults_to_legacy_compatible_false():
    settings = Settings.from_env(base_env())
    assert settings.enforce_ai_application_registry is False


@pytest.mark.parametrize("value", ["true", "TRUE"])
def test_ai_application_registry_enforcement_can_be_enabled(value: str):
    settings = Settings.from_env(
        base_env(PACA_ENFORCE_AI_APPLICATION_REGISTRY=value)
    )
    assert settings.enforce_ai_application_registry is True


@pytest.mark.parametrize("value", ["", "yes", "1", "on", "enabled", "falsehood"])
def test_ai_application_registry_enforcement_rejects_ambiguous_values(value: str):
    with pytest.raises(ConfigurationError, match="exactly 'true' or 'false'"):
        Settings.from_env(
            base_env(PACA_ENFORCE_AI_APPLICATION_REGISTRY=value)
        )


def test_compose_internal_database_and_opa_urls_are_accepted():
    settings = Settings.from_env(base_env())
    assert settings.database_url.startswith("postgresql://")
    assert settings.opa_url == "http://opa:8181"


def test_railway_private_opa_fqdn_is_allowed_over_http():
    settings = Settings.from_env(
        base_env(PACA_OPA_URL="http://opa.railway.internal:8080")
    )
    assert settings.opa_url == "http://opa.railway.internal:8080"
    assert settings.opa_bearer_token is None
    assert settings.opa_oauth_token_url is None


def test_railway_private_opa_fqdn_requires_its_configured_port():
    with pytest.raises(ConfigurationError, match="must use port 8080"):
        Settings.from_env(
            base_env(PACA_OPA_URL="http://opa.railway.internal:8181")
        )


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.railway.internal:8080",
        "http://opa.railway.internal.attacker.example:8080",
        "http://opa.railway.internal.example:8080",
    ],
)
def test_only_exact_railway_private_opa_hostname_is_allowed_over_http(url: str):
    with pytest.raises(ConfigurationError, match="must use HTTPS"):
        Settings.from_env(base_env(PACA_OPA_URL=url))


def test_remote_database_requires_full_tls_verification():
    with pytest.raises(ConfigurationError, match="sslmode=verify-full"):
        Settings.from_env(
            base_env(PACA_DATABASE_URL="postgresql://user:password@db.example.org/paca")
        )
    settings = Settings.from_env(
        base_env(
            PACA_DATABASE_URL=(
                "postgresql://user:password@db.example.org/paca?sslmode=verify-full"
            )
        )
    )
    assert "sslmode=verify-full" in settings.database_url


def test_remote_database_accepts_explicit_root_ca_without_weakening_tls():
    certificate = (
        "-----BEGIN CERTIFICATE-----\n"
        "YWJj\n"
        "-----END CERTIFICATE-----"
    )
    settings = Settings.from_env(
        base_env(
            PACA_DATABASE_URL=(
                "postgresql://user:password@postgres.railway.internal/paca?sslmode=verify-full"
            ),
            PACA_DATABASE_SSLROOTCERT_PEM=certificate,
        )
    )
    assert settings.database_sslrootcert_pem == certificate
    assert "sslmode=verify-full" in settings.database_url


def test_database_root_ca_rejects_invalid_pem():
    with pytest.raises(ConfigurationError, match="public PEM certificate"):
        Settings.from_env(
            base_env(PACA_DATABASE_SSLROOTCERT_PEM="not-a-certificate")
        )


def test_database_root_ca_rejects_private_key_material():
    with pytest.raises(ConfigurationError, match="public PEM certificate"):
        Settings.from_env(
            base_env(
                PACA_DATABASE_SSLROOTCERT_PEM=(
                    "-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----"
                )
            )
        )


def test_database_root_ca_can_override_legacy_url_sslrootcert():
    certificate = (
        "-----BEGIN CERTIFICATE-----\n"
        "YWJj\n"
        "-----END CERTIFICATE-----"
    )
    settings = Settings.from_env(
        base_env(
            PACA_DATABASE_URL=(
                "postgresql://user:password@postgres.railway.internal/paca"
                "?sslmode=verify-full&sslrootcert=/tmp/old-ca.crt"
            ),
            PACA_DATABASE_SSLROOTCERT_PEM=certificate,
        )
    )
    assert settings.database_sslrootcert_pem == certificate
    assert "sslmode=verify-full" in settings.database_url


@pytest.mark.parametrize("url", ["http://opa.example.org:8181", "http://policy.internal:8181"])
def test_remote_opa_must_use_https(url: str):
    with pytest.raises(ConfigurationError, match="HTTPS"):
        Settings.from_env(base_env(PACA_OPA_URL=url))


def test_remote_http_api_destination_is_rejected():
    with pytest.raises(ConfigurationError, match="HTTPS"):
        Settings.from_env(
            base_env(PACA_API_BASE_URL="http://api.example.org")
        )


def test_loopback_http_api_destination_is_allowed_for_local_testing():
    settings = Settings.from_env(base_env(PACA_API_BASE_URL="http://127.0.0.1:9010"))
    assert settings.api_base_url == "http://127.0.0.1:9010"


def test_non_https_oidc_issuer_is_rejected():
    with pytest.raises(ConfigurationError, match="HTTPS"):
        Settings.from_env(base_env(PACA_JWT_ISSUER="http://identity.example.org/"))


def test_tenant_context_key_must_be_256_bit_hex():
    with pytest.raises(ConfigurationError, match="64 hexadecimal"):
        Settings.from_env(base_env(PACA_TENANT_CONTEXT_HMAC_KEY="too-short"))


def test_tenant_context_key_id_is_strictly_validated():
    with pytest.raises(ConfigurationError, match="KEY_ID"):
        Settings.from_env(base_env(PACA_TENANT_CONTEXT_KEY_ID="bad key id"))


def test_jwt_token_profile_is_explicit_and_defaults_to_oidc_compatibility():
    default = Settings.from_env(base_env())
    assert default.jwt_token_profile == "oidc"

    strict = Settings.from_env(base_env(PACA_JWT_TOKEN_PROFILE="rfc9068"))
    assert strict.jwt_token_profile == "rfc9068"


@pytest.mark.parametrize("profile", ["", "auth0", "jwt", "RFC9068-invalid"])
def test_unknown_jwt_token_profile_is_rejected(profile):
    with pytest.raises(ConfigurationError, match="PACA_JWT_TOKEN_PROFILE"):
        Settings.from_env(base_env(PACA_JWT_TOKEN_PROFILE=profile))


def test_access_token_purpose_claim_is_configurable_and_defaults_to_access():
    settings = Settings.from_env(base_env())
    assert settings.jwt_token_use_claim == "token_use"
    assert settings.jwt_expected_token_use == "access"

    custom = Settings.from_env(
        base_env(
            PACA_JWT_TOKEN_USE_CLAIM="paca_token_type",
            PACA_JWT_EXPECTED_TOKEN_USE="api_access",
        )
    )
    assert custom.jwt_token_use_claim == "paca_token_type"
    assert custom.jwt_expected_token_use == "api_access"


@pytest.mark.parametrize(
    "overrides",
    [
        {"PACA_JWT_TOKEN_USE_CLAIM": ""},
        {"PACA_JWT_TOKEN_USE_CLAIM": "bad claim name"},
        {"PACA_JWT_EXPECTED_TOKEN_USE": ""},
    ],
)
def test_invalid_access_token_purpose_configuration_is_rejected(overrides):
    with pytest.raises(ConfigurationError, match="TOKEN_USE"):
        Settings.from_env(base_env(**overrides))


def test_remote_opa_requires_bearer_credential():
    with pytest.raises(ConfigurationError, match="PACA_OPA_BEARER_TOKEN"):
        Settings.from_env(base_env(PACA_OPA_URL="https://opa.example.org:8181"))
    settings = Settings.from_env(
        base_env(
            PACA_OPA_URL="https://opa.example.org:8181",
            PACA_OPA_BEARER_TOKEN="opa-service-token",
        )
    )
    assert settings.opa_bearer_token == "opa-service-token"


@pytest.mark.parametrize("token", ["has spaces", "bad\ntoken"])
def test_opa_bearer_credential_rejects_whitespace(token: str):
    with pytest.raises(ConfigurationError, match="PACA_OPA_BEARER_TOKEN"):
        Settings.from_env(base_env(PACA_OPA_BEARER_TOKEN=token))


def test_remote_downstream_routes_require_a_service_credential():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    with pytest.raises(ConfigurationError, match="PACA_API_BEARER_TOKEN"):
        Settings.from_env(
            base_env(
                PACA_API_BASE_URL="https://api.example.org",
                PACA_API_ROUTES_JSON=routes,
            )
        )
    settings = Settings.from_env(
        base_env(
            PACA_API_BASE_URL="https://api.example.org",
            PACA_API_ROUTES_JSON=routes,
            PACA_API_BEARER_TOKEN="downstream-service-token",
        )
    )
    assert settings.api_bearer_token == "downstream-service-token"


def test_loopback_downstream_route_can_use_local_development_without_service_token():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    settings = Settings.from_env(
        base_env(
            PACA_API_BASE_URL="http://127.0.0.1:9010",
            PACA_API_ROUTES_JSON=routes,
        )
    )
    assert settings.api_base_url == "http://127.0.0.1:9010"
    assert settings.api_bearer_token is None



def test_remote_opa_accepts_oauth_client_credentials_instead_of_static_token():
    settings = Settings.from_env(
        base_env(
            PACA_OPA_URL="https://opa.example.org:8181",
            PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
            PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
            PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
            PACA_OPA_OAUTH_SCOPE="opa.decide",
            PACA_OPA_OAUTH_RESOURCE="https://opa.example.org/",
        )
    )
    assert settings.opa_bearer_token is None
    assert settings.opa_oauth_token_url == "https://identity.example.org/oauth/token"
    assert settings.opa_oauth_client_id == "paca-opa-client"
    assert settings.opa_oauth_client_secret == "opa-secret"
    assert settings.opa_oauth_scope == "opa.decide"
    assert settings.opa_oauth_resource == "https://opa.example.org/"
    assert settings.opa_oauth_audience is None


def test_remote_downstream_route_accepts_independent_oauth_client_credentials():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    settings = Settings.from_env(
        base_env(
            PACA_API_BASE_URL="https://api.example.org",
            PACA_API_ROUTES_JSON=routes,
            PACA_API_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
            PACA_API_OAUTH_CLIENT_ID="paca-api-client",
            PACA_API_OAUTH_CLIENT_SECRET="api-secret",
            PACA_API_OAUTH_SCOPE="documents.write",
            PACA_API_OAUTH_RESOURCE="https://api.example.org/",
        )
    )
    assert settings.api_bearer_token is None
    assert settings.api_oauth_token_url == "https://identity.example.org/oauth/token"
    assert settings.api_oauth_client_id == "paca-api-client"
    assert settings.api_oauth_client_secret == "api-secret"
    assert settings.api_oauth_scope == "documents.write"
    assert settings.api_oauth_resource == "https://api.example.org/"
    assert settings.api_oauth_audience is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"PACA_OPA_OAUTH_TOKEN_URL": "https://identity.example.org/token"},
        {"PACA_OPA_OAUTH_CLIENT_ID": "paca-client"},
        {"PACA_OPA_OAUTH_CLIENT_SECRET": "secret"},
    ],
)
def test_partial_opa_oauth_configuration_is_rejected(overrides):
    with pytest.raises(ConfigurationError, match="must be configured together"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                **overrides,
            )
        )


def test_static_opa_token_and_oauth_credentials_cannot_be_combined():
    with pytest.raises(ConfigurationError, match="mutually exclusive"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                PACA_OPA_BEARER_TOKEN="static-token",
                PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/token",
                PACA_OPA_OAUTH_CLIENT_ID="paca-opa",
                PACA_OPA_OAUTH_CLIENT_SECRET="secret",
            )
        )


def test_remote_oauth_token_endpoint_requires_https():
    with pytest.raises(ConfigurationError, match="HTTPS"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                PACA_OPA_OAUTH_TOKEN_URL="http://identity.example.org/token",
                PACA_OPA_OAUTH_CLIENT_ID="paca-opa",
                PACA_OPA_OAUTH_CLIENT_SECRET="secret",
            )
        )


def test_api_oauth_settings_require_configured_downstream_routes():
    with pytest.raises(ConfigurationError, match="require PACA_API_BASE_URL"):
        Settings.from_env(
            base_env(
                PACA_API_OAUTH_TOKEN_URL="https://identity.example.org/token",
                PACA_API_OAUTH_CLIENT_ID="paca-api",
                PACA_API_OAUTH_CLIENT_SECRET="secret",
            )
        )


def test_opa_and_api_oauth_clients_must_have_distinct_client_ids():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    with pytest.raises(ConfigurationError, match="different client IDs"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/token",
                PACA_OPA_OAUTH_CLIENT_ID="shared-client",
                PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
                PACA_OPA_OAUTH_RESOURCE="https://opa.example.org/",
                PACA_API_BASE_URL="https://api.example.org",
                PACA_API_ROUTES_JSON=routes,
                PACA_API_OAUTH_TOKEN_URL="https://identity.example.org/token",
                PACA_API_OAUTH_CLIENT_ID="shared-client",
                PACA_API_OAUTH_CLIENT_SECRET="api-secret",
                PACA_API_OAUTH_RESOURCE="https://api.example.org/",
            )
        )


def test_opa_and_api_oauth_clients_must_have_distinct_client_secrets():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    with pytest.raises(ConfigurationError, match="different client secrets"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/token",
                PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
                PACA_OPA_OAUTH_CLIENT_SECRET="shared-secret",
                PACA_OPA_OAUTH_RESOURCE="https://opa.example.org/",
                PACA_API_BASE_URL="https://api.example.org",
                PACA_API_ROUTES_JSON=routes,
                PACA_API_OAUTH_TOKEN_URL="https://identity.example.org/token",
                PACA_API_OAUTH_CLIENT_ID="paca-api-client",
                PACA_API_OAUTH_CLIENT_SECRET="shared-secret",
                PACA_API_OAUTH_RESOURCE="https://api.example.org/",
            )
        )


def test_opa_and_api_static_bearer_tokens_must_be_distinct():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    with pytest.raises(ConfigurationError, match="static bearer tokens must be different"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                PACA_OPA_BEARER_TOKEN="shared-static-token",
                PACA_API_BASE_URL="https://api.example.org",
                PACA_API_ROUTES_JSON=routes,
                PACA_API_BEARER_TOKEN="shared-static-token",
            )
        )


def test_settings_repr_does_not_expose_database_or_service_credentials():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    settings = Settings.from_env(
        base_env(
            PACA_DATABASE_URL="postgresql://paca_runtime:db-secret-not-for-repr@database:5432/paca",
            PACA_TENANT_CONTEXT_HMAC_KEY="abcdef0123456789" * 4,
            PACA_OPA_URL="https://opa.example.org",
            PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
            PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
            PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret-not-for-repr",
            PACA_OPA_OAUTH_RESOURCE="https://opa.example.org/",
            PACA_API_BASE_URL="https://api.example.org",
            PACA_API_ROUTES_JSON=routes,
            PACA_API_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
            PACA_API_OAUTH_CLIENT_ID="paca-api-client",
            PACA_API_OAUTH_CLIENT_SECRET="api-secret-not-for-repr",
            PACA_API_OAUTH_RESOURCE="https://api.example.org/",
        )
    )
    rendered = repr(settings)
    for secret in (
        "db-secret-not-for-repr",
        "abcdef0123456789" * 4,
        "opa-secret-not-for-repr",
        "api-secret-not-for-repr",
    ):
        assert secret not in rendered



def test_remote_oauth_credentials_require_a_resource_indicator():
    with pytest.raises(ConfigurationError, match="RESOURCE"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
                PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
                PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
                PACA_OPA_OAUTH_SCOPE="opa.decide",
            )
        )
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    with pytest.raises(ConfigurationError, match="RESOURCE"):
        Settings.from_env(
            base_env(
                PACA_API_BASE_URL="https://api.example.org",
                PACA_API_ROUTES_JSON=routes,
                PACA_API_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
                PACA_API_OAUTH_CLIENT_ID="paca-api-client",
                PACA_API_OAUTH_CLIENT_SECRET="api-secret",
                PACA_API_OAUTH_SCOPE="documents.write",
            )
        )


def test_oauth_resource_indicator_must_be_an_absolute_uri_without_fragment():
    with pytest.raises(ConfigurationError, match="absolute HTTPS resource URI"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
                PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
                PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
                PACA_OPA_OAUTH_RESOURCE="https://opa.example.org/#bad",
            )
        )



def test_opa_and_api_oauth_resource_indicators_must_be_distinct():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    with pytest.raises(ConfigurationError, match="resource indicators must be different"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
                PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
                PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
                PACA_OPA_OAUTH_RESOURCE="https://shared.example.org/",
                PACA_API_BASE_URL="https://api.example.org",
                PACA_API_ROUTES_JSON=routes,
                PACA_API_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
                PACA_API_OAUTH_CLIENT_ID="paca-api-client",
                PACA_API_OAUTH_CLIENT_SECRET="api-secret",
                PACA_API_OAUTH_RESOURCE="https://shared.example.org/",
            )
        )


def test_demo_console_is_disabled_by_default():
    settings = Settings.from_env(base_env())
    assert settings.demo_console_enabled is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [("true", True), ("TRUE", True), ("false", False), (" False ", False)],
)
def test_demo_console_flag_requires_explicit_boolean(value: str, expected: bool):
    settings = Settings.from_env(base_env(PACA_DEMO_CONSOLE_ENABLED=value))
    assert settings.demo_console_enabled is expected


@pytest.mark.parametrize("value", ["", "yes", "1", "on", "enabled", "falsehood"])
def test_demo_console_flag_rejects_ambiguous_values(value: str):
    with pytest.raises(ConfigurationError, match="PACA_DEMO_CONSOLE_ENABLED"):
        Settings.from_env(base_env(PACA_DEMO_CONSOLE_ENABLED=value))



def test_enterprise_policy_enforcement_defaults_to_disabled():
    settings = Settings.from_env(base_env())
    assert settings.enforce_ai_application_registry is False
    assert settings.enforce_enterprise_policy is False


@pytest.mark.parametrize("value", ["true", "TRUE"])
def test_enterprise_policy_enforcement_requires_and_accepts_enabled_registry(value: str):
    settings = Settings.from_env(
        base_env(
            PACA_ENFORCE_AI_APPLICATION_REGISTRY="true",
            PACA_ENFORCE_ENTERPRISE_POLICY=value,
        )
    )
    assert settings.enforce_ai_application_registry is True
    assert settings.enforce_enterprise_policy is True


@pytest.mark.parametrize("value", ["", "yes", "1", "on", "enabled", "falsehood"])
def test_enterprise_policy_enforcement_rejects_ambiguous_values(value: str):
    with pytest.raises(ConfigurationError, match="exactly 'true' or 'false'"):
        Settings.from_env(
            base_env(
                PACA_ENFORCE_AI_APPLICATION_REGISTRY="true",
                PACA_ENFORCE_ENTERPRISE_POLICY=value,
            )
        )


def test_enterprise_policy_enforcement_cannot_bypass_registry_requirement():
    with pytest.raises(ConfigurationError, match="requires PACA_ENFORCE_AI_APPLICATION_REGISTRY=true"):
        Settings.from_env(
            base_env(PACA_ENFORCE_ENTERPRISE_POLICY="true")
        )


def test_security_analyst_settings_are_optional_and_secrets_are_hidden_from_repr():
    settings = Settings.from_env(base_env())
    assert settings.security_analyst_api_url is None
    assert settings.security_analyst_model is None
    assert settings.security_analyst_api_key is None

    configured = Settings.from_env(
        base_env(
            PACA_SECURITY_ANALYST_API_URL="https://api.openai.com/v1/chat/completions",
            PACA_SECURITY_ANALYST_MODEL="gpt-4o-mini",
            PACA_SECURITY_ANALYST_API_KEY="synthetic-test-secret",
        )
    )
    assert configured.security_analyst_api_url == (
        "https://api.openai.com/v1/chat/completions"
    )
    assert configured.security_analyst_model == "gpt-4o-mini"
    assert configured.security_analyst_api_key == "synthetic-test-secret"
    assert "synthetic-test-secret" not in repr(configured)


@pytest.mark.parametrize(
    "overrides",
    [
        {"PACA_SECURITY_ANALYST_API_URL": "https://model.example.test/v1/chat/completions"},
        {"PACA_SECURITY_ANALYST_MODEL": "security-model"},
        {
            "PACA_SECURITY_ANALYST_API_KEY": "orphaned-secret",
        },
        {
            "PACA_SECURITY_ANALYST_API_URL": "http://model.example.test/v1/chat/completions",
            "PACA_SECURITY_ANALYST_MODEL": "security-model",
        },
        {
            "PACA_SECURITY_ANALYST_API_URL": "https://model.example.test/v1/chat/completions",
            "PACA_SECURITY_ANALYST_MODEL": "security-model?key=secret",
        },
    ],
)
def test_security_analyst_settings_reject_partial_or_insecure_configuration(
    overrides: dict[str, str],
):
    with pytest.raises(ConfigurationError):
        Settings.from_env(base_env(**overrides))


def test_evidence_encryption_key_is_optional_and_hidden_from_settings_repr():
    default = Settings.from_env(base_env())
    assert default.evidence_encryption_key is None
    assert default.evidence_encryption_key_id == "v1"

    raw_key = "ab" * 32
    configured = Settings.from_env(
        base_env(
            PACA_EVIDENCE_ENCRYPTION_KEY_HEX=raw_key,
            PACA_EVIDENCE_ENCRYPTION_KEY_ID="evidence-key-2026-01",
        )
    )
    assert configured.evidence_encryption_key == bytes.fromhex(raw_key)
    assert configured.evidence_encryption_key_id == "evidence-key-2026-01"
    assert raw_key not in repr(configured)


@pytest.mark.parametrize("key", ["not-hex", "ab", "ab" * 31, "gg" * 32])
def test_evidence_encryption_key_rejects_invalid_hex_or_length(key: str):
    with pytest.raises(ConfigurationError, match="PACA_EVIDENCE_ENCRYPTION_KEY_HEX"):
        Settings.from_env(base_env(PACA_EVIDENCE_ENCRYPTION_KEY_HEX=key))


@pytest.mark.parametrize("key_id", ["", " ", "key with spaces", "../key", "key?x"])
def test_evidence_encryption_key_id_rejects_unsafe_values(key_id: str):
    with pytest.raises(ConfigurationError, match="PACA_EVIDENCE_ENCRYPTION_KEY_ID"):
        Settings.from_env(
            base_env(
                PACA_EVIDENCE_ENCRYPTION_KEY_ID=key_id,
                PACA_EVIDENCE_ENCRYPTION_KEY_HEX="cd" * 32,
            )
        )


def test_metrics_are_disabled_by_default():
    settings = Settings.from_env(base_env())
    assert settings.metrics_enabled is False
    assert settings.metrics_bearer_token is None


def test_metrics_endpoint_requires_a_distinct_long_bearer_token():
    token = "m" * 48
    settings = Settings.from_env(
        base_env(PACA_METRICS_ENABLED="true", PACA_METRICS_BEARER_TOKEN=token)
    )
    assert settings.metrics_enabled is True
    assert settings.metrics_bearer_token == token
    assert token not in repr(settings)


@pytest.mark.parametrize("token", ["", "short", "m" * 31, "m" * 32 + " "])
def test_metrics_configuration_fails_closed_without_valid_token(token: str):
    with pytest.raises(ConfigurationError, match="PACA_METRICS"):
        Settings.from_env(
            base_env(PACA_METRICS_ENABLED="true", PACA_METRICS_BEARER_TOKEN=token)
        )


def test_metrics_token_must_not_reuse_another_service_credential():
    token = "shared-secret-" + ("x" * 40)
    with pytest.raises(ConfigurationError, match="must not reuse another PACA credential"):
        Settings.from_env(
            base_env(
                PACA_METRICS_ENABLED="true",
                PACA_METRICS_BEARER_TOKEN=token,
                PACA_OPA_BEARER_TOKEN=token,
            )
        )



def test_metrics_token_must_not_reuse_database_password():
    token = "metrics@secret-" + ("x" * 40)
    database_url = f"postgresql://paca_runtime:metrics%40secret-{'x' * 40}@database:5432/paca"
    with pytest.raises(ConfigurationError, match="must not reuse another PACA credential"):
        Settings.from_env(
            base_env(
                PACA_DATABASE_URL=database_url,
                PACA_METRICS_ENABLED="true",
                PACA_METRICS_BEARER_TOKEN=token,
            )
        )


def test_metrics_token_must_not_reuse_evidence_encryption_key():
    token = "AB" * 32
    with pytest.raises(ConfigurationError, match="must not reuse another PACA credential"):
        Settings.from_env(
            base_env(
                PACA_METRICS_ENABLED="true",
                PACA_METRICS_BEARER_TOKEN=token,
                PACA_EVIDENCE_ENCRYPTION_KEY_HEX=token,
            )
        )


def test_metrics_token_must_not_reuse_hmac_key_case_insensitively():
    token = "AB" * 32
    with pytest.raises(ConfigurationError, match="must not reuse another PACA credential"):
        Settings.from_env(
            base_env(
                PACA_METRICS_ENABLED="true",
                PACA_METRICS_BEARER_TOKEN=token,
                PACA_TENANT_CONTEXT_HMAC_KEY=("ab" * 32),
            )
        )


def test_opa_private_ca_is_accepted_and_excluded_from_settings_repr():
    ca_pem = make_ca_certificate_pem()
    settings = Settings.from_env(
        base_env(
            PACA_OPA_URL="https://opa.example.org",
            PACA_OPA_BEARER_TOKEN="test-opaque-service-token",
            PACA_OPA_TLS_CA_PEM=ca_pem,
        )
    )
    assert settings.opa_tls_ca_pem == ca_pem.strip()
    assert ca_pem not in repr(settings)


@pytest.mark.parametrize(
    ("opa_url", "ca_pem", "message"),
    [
        ("http://opa:8181", "-----BEGIN CERTIFICATE-----\\nYWJj\\n-----END CERTIFICATE-----", "requires an HTTPS OPA URL"),
        ("https://opa.example.org", "not-a-certificate", "CA certificates only"),
        ("https://opa.example.org", "-----BEGIN CERTIFICATE-----\\nYWJj\\n-----END CERTIFICATE-----", "valid PEM-encoded CA certificates"),
        ("https://opa.example.org", "-----BEGIN PRIVATE KEY-----\\nYWJj\\n-----END PRIVATE KEY-----", "CA certificates only"),
    ],
)
def test_opa_tls_ca_rejects_insecure_or_invalid_material(opa_url, ca_pem, message):
    with pytest.raises(ConfigurationError, match=message):
        Settings.from_env(
            base_env(
                PACA_OPA_URL=opa_url,
                PACA_OPA_BEARER_TOKEN="test-opaque-service-token",
                PACA_OPA_TLS_CA_PEM=ca_pem,
            )
        )



def test_auth0_opa_oauth_configuration_uses_audience_indicator():
    settings = Settings.from_env(
        base_env(
            PACA_OPA_URL="https://opa.example.org:8080",
            PACA_OPA_OAUTH_TOKEN_URL="https://paca-prototype-ai-enterprise.uk.auth0.com/oauth/token",
            PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
            PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
            PACA_OPA_OAUTH_SCOPE="opa.decide",
            PACA_OPA_OAUTH_AUDIENCE="https://paca-opa.example.test/",
        )
    )
    assert settings.opa_oauth_resource is None
    assert settings.opa_oauth_audience == "https://paca-opa.example.test/"


def test_auth0_opa_audience_and_rfc8707_resource_are_mutually_exclusive():
    with pytest.raises(ConfigurationError, match="exactly one"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org:8080",
                PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
                PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
                PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
                PACA_OPA_OAUTH_RESOURCE="https://opa.example.org/",
                PACA_OPA_OAUTH_AUDIENCE="https://opa.example.org/",
            )
        )


def test_remote_opa_accepts_auth0_audience_without_resource_parameter():
    settings = Settings.from_env(
        base_env(
            PACA_OPA_URL="https://opa.example.org:8080",
            PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
            PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
            PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
            PACA_OPA_OAUTH_SCOPE="opa.decide",
            PACA_OPA_OAUTH_AUDIENCE="https://opa.example.org/",
        )
    )
    assert settings.opa_oauth_audience == "https://opa.example.org/"
    assert settings.opa_oauth_resource is None


def test_invalid_auth0_oauth_audience_is_rejected():
    with pytest.raises(ConfigurationError, match="absolute HTTPS audience URI"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org:8080",
                PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
                PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
                PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
                PACA_OPA_OAUTH_AUDIENCE="http://opa.example.org/",
            )
        )


def test_opa_and_api_oauth_targets_must_be_distinct_across_parameter_types():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    with pytest.raises(ConfigurationError, match="audience/resource indicators must be different"):
        Settings.from_env(
            base_env(
                PACA_OPA_URL="https://opa.example.org",
                PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/token",
                PACA_OPA_OAUTH_CLIENT_ID="paca-opa-client",
                PACA_OPA_OAUTH_CLIENT_SECRET="opa-secret",
                PACA_OPA_OAUTH_AUDIENCE="https://shared.example.org/",
                PACA_API_BASE_URL="https://api.example.org",
                PACA_API_ROUTES_JSON=routes,
                PACA_API_OAUTH_TOKEN_URL="https://identity.example.org/token",
                PACA_API_OAUTH_CLIENT_ID="paca-api-client",
                PACA_API_OAUTH_CLIENT_SECRET="api-secret",
                PACA_API_OAUTH_RESOURCE="https://shared.example.org/",
            )
        )


def test_auth0_downstream_api_oauth_configuration_uses_audience_indicator():
    routes = '{"document.update":{"method":"PATCH","path":"/v1/documents/{resource_id}","args_mode":"json"}}'
    settings = Settings.from_env(
        base_env(
            PACA_API_BASE_URL="https://api.example.org",
            PACA_API_ROUTES_JSON=routes,
            PACA_API_OAUTH_TOKEN_URL="https://paca-prototype-ai-enterprise.uk.auth0.com/oauth/token",
            PACA_API_OAUTH_CLIENT_ID="paca-api-client",
            PACA_API_OAUTH_CLIENT_SECRET="api-secret",
            PACA_API_OAUTH_SCOPE="documents.write",
            PACA_API_OAUTH_AUDIENCE="https://paca-api.example.test/",
        )
    )
    assert settings.api_oauth_resource is None
    assert settings.api_oauth_audience == "https://paca-api.example.test/"


@pytest.mark.parametrize("target", ["PACA_OPA_OAUTH_AUDIENCE", "PACA_OPA_OAUTH_RESOURCE"])
def test_gateway_and_opa_have_distinct_recipients(target):
    env = base_env(
        PACA_JWT_AUDIENCE="https://gateway.example.org/",
        PACA_OPA_URL="https://opa.example.org/",
        PACA_OPA_OAUTH_TOKEN_URL="https://identity.example.org/oauth/token",
        PACA_OPA_OAUTH_CLIENT_ID="decision-client",
        PACA_OPA_OAUTH_CLIENT_SECRET="test-only",
        PACA_OPA_OAUTH_SCOPE="opa.decide",
    )
    env[target] = env["PACA_JWT_AUDIENCE"]
    with pytest.raises(ConfigurationError, match="Gateway and OPA"):
        Settings.from_env(env)
    env[target] = "https://decision.example.org/"
    assert Settings.from_env(env).jwt_audience == env["PACA_JWT_AUDIENCE"]


def test_dpop_configuration_is_opt_in_and_requires_a_trusted_origin():
    assert Settings.from_env(base_env()).dpop_public_origin is None
    with pytest.raises(ConfigurationError):
        Settings.from_env(base_env(PACA_DPOP_REQUIRED_FOR_EFFECTS="true"))
    for origin in ("https://host.test/a", "https://user@host.test", "http://host.test", "https://host.test?"):
        with pytest.raises(ConfigurationError):
            Settings.from_env(base_env(PACA_DPOP_PUBLIC_ORIGIN=origin))
    settings = Settings.from_env(base_env(PACA_DPOP_PUBLIC_ORIGIN="https://gateway.example.test/",
                                           PACA_DPOP_REQUIRED_FOR_EFFECTS="true"))
    assert settings.dpop_public_origin == "https://gateway.example.test"
    assert settings.dpop_required_for_effects is True


def test_reviewed_client_bindings_require_registry_and_policy():
    reviewed = json.dumps([{
        "client_id": "client-a", "tenant_id": "tenant-a",
        "workload_id": "workload-a", "department_id": "department-a",
    }])
    assert Settings.from_env(base_env()).reviewed_client_bindings == "[]"
    with pytest.raises(ConfigurationError, match="PACA_REVIEWED_CLIENT_BINDINGS"):
        Settings.from_env(base_env(PACA_REVIEWED_CLIENT_BINDINGS=reviewed))
    settings = Settings.from_env(base_env(
        PACA_REVIEWED_CLIENT_BINDINGS=reviewed,
        PACA_JWT_CLAIM_NAMESPACE="https://claims.example",
        PACA_ENFORCE_AI_APPLICATION_REGISTRY="true",
        PACA_ENFORCE_ENTERPRISE_POLICY="true",
    ))
    assert settings.reviewed_client_bindings == reviewed


@pytest.mark.parametrize("raw", [
    "null", "{}", '[{"client_id":"one","client_id":"two"}]',
    '[{"client_id":"a","tenant_id":"t","workload_id":"w","department_id":"d","secret":"x"}]',
    '[{"client_id":"a","tenant_id":"t","workload_id":"w","department_id":"d"},'
    '{"client_id":"b","tenant_id":"t","workload_id":"w","department_id":"d"}]',
    '[{"client_id":"a","tenant_id":"t","workload_id":"w","department_id":"d"},'
    '{"client_id":"a","tenant_id":"t","workload_id":"x","department_id":"d"}]',
])
def test_invalid_reviewed_client_binding_configuration_is_rejected(raw):
    with pytest.raises(ConfigurationError, match="PACA_REVIEWED_CLIENT_BINDINGS"):
        Settings.from_env(base_env(PACA_REVIEWED_CLIENT_BINDINGS=raw))
