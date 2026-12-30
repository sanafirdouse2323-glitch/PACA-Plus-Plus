from __future__ import annotations

import logging
import os
from pathlib import Path

from .adapters import (
    AdapterRouter,
    EffectRejected,
    HttpAPIAdapter,
    SandboxedFileAdapter,
    ToolRegistryAdapter,
)
from .app import create_app
from .auth import JWTAuthenticator
from .config import Settings
from .database_tls import database_url_with_sslrootcert
from .gateway_ha import GatewayHA
from .gateway_host import verify_gateway_host
from .invoice_binding import INFERENCE_POLICY, invoice_binding
from .opa import OPAClient
from .registry_retrieval import RegistryRetrievalAdapter
from .retrieval import validate_document_root
from .service_tokens import ClientCredentialsTokenProvider
from .store import PostgresStore
from .telemetry import JsonLogFormatter, suppress_sensitive_access_logs

_root_logger = logging.getLogger()
if not any(getattr(handler, "_paca_json_handler", False) for handler in _root_logger.handlers):
    _json_handler = logging.StreamHandler()
    _json_handler.setFormatter(JsonLogFormatter())
    _json_handler._paca_json_handler = True
    _root_logger.addHandler(_json_handler)
_root_logger.setLevel(logging.INFO)
suppress_sensitive_access_logs()

settings = Settings.from_env()
if invoice_binding() is not None and not (
    settings.enforce_ai_application_registry and settings.enforce_enterprise_policy
):
    raise RuntimeError("invoice binding requires registry and enterprise policy enforcement")
gateway_ha = GatewayHA.from_env()
if gateway_ha is not None:
    verify_gateway_host()
    if settings.file_root or not (settings.enforce_ai_application_registry and settings.enforce_enterprise_policy):
        raise RuntimeError("gateway_ha_requires_registry_policy_and_no_host_local_file_adapter")
store = PostgresStore(
    database_url_with_sslrootcert(settings.database_url, settings.database_sslrootcert_pem),
    settings.tenant_context_hmac_key,
    settings.tenant_context_key_id,
    gateway_ha=gateway_ha,
    tenant_execution_limit=settings.distributed_tenant_execution_limit,
    tenant_permit_rate=settings.distributed_tenant_permit_rate,
    reporting_pool_size=settings.reporting_pool_size,
)
opa_token_provider = (
    ClientCredentialsTokenProvider(
        settings.opa_oauth_token_url or "",
        settings.opa_oauth_client_id or "",
        settings.opa_oauth_client_secret or "",
        scope=settings.opa_oauth_scope,
        resource=settings.opa_oauth_resource,
        audience=settings.opa_oauth_audience,
        timeout_seconds=settings.opa_timeout_seconds,
    )
    if settings.opa_oauth_token_url
    else None
)
opa = OPAClient(
    settings.opa_url,
    settings.opa_decision_path,
    settings.expected_policy_revision,
    settings.opa_timeout_seconds,
    bearer_token=settings.opa_bearer_token,
    token_provider=opa_token_provider,
    tls_ca_pem=settings.opa_tls_ca_pem,
    tls_client_cert_pem_b64=settings.opa_tls_client_cert_pem_b64,
    tls_client_key_pem_b64=settings.opa_tls_client_key_pem_b64,
)
authenticator = JWTAuthenticator(
    settings.jwt_issuer,
    settings.jwt_audience,
    settings.jwt_jwks_url,
    settings.jwt_timeout_seconds,
    token_use_claim=settings.jwt_token_use_claim,
    expected_token_use=settings.jwt_expected_token_use,
    claim_namespace=settings.jwt_claim_namespace,
    subject_cutoffs_json=os.environ.get("PACA_SUBJECT_CUTOFFS_JSON", "[]"),
    token_profile=settings.jwt_token_profile,
    reviewed_client_bindings=settings.reviewed_client_bindings,
)

# Only emit validated choices and flags. Never serialize Settings or token data.
logging.getLogger("paca_service").info(
    "PACA_GATEWAY_CONFIG jwt_profile=%s registry=%s enterprise_policy=%s opa_oauth=%s",
    settings.jwt_token_profile,
    settings.enforce_ai_application_registry,
    settings.enforce_enterprise_policy,
    opa_token_provider is not None,
)

adapters = []
if settings.api_routes:
    api_token_provider = (
        ClientCredentialsTokenProvider(
            settings.api_oauth_token_url or "",
            settings.api_oauth_client_id or "",
            settings.api_oauth_client_secret or "",
            scope=settings.api_oauth_scope,
            resource=settings.api_oauth_resource,
            audience=settings.api_oauth_audience,
            timeout_seconds=settings.execution_timeout_seconds,
        )
        if settings.api_oauth_token_url
        else None
    )
    adapters.append(
        HttpAPIAdapter(
            settings.api_base_url or "",
            settings.api_routes,
            settings.execution_timeout_seconds,
            bearer_token=settings.api_bearer_token,
            token_provider=api_token_provider,
            effect_key=settings.api_effect_key,
            require_effect_contract=gateway_ha is not None,
            tls_ca_file=settings.api_tls_ca_file,
        )
    )

tools = ToolRegistryAdapter()


def word_count_tool(tool_input: dict, request: object) -> dict:
    """Small read-only example tool. Replace or extend only with trusted handlers."""
    value = tool_input.get("text")
    if not isinstance(value, str) or len(value.encode("utf-8")) > 100_000:
        raise EffectRejected("word_count_requires_text_under_100kb")
    return {"word_count": len(value.split()), "character_count": len(value)}


tools.register("text.word_count", word_count_tool)
adapters.append(tools)

if settings.file_root:
    root = Path(settings.file_root)
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    adapters.append(SandboxedFileAdapter(str(root)))

if settings.file_root and set(settings.api_routes).intersection({"file.read", "file.create"}):
    raise RuntimeError("ambiguous_adapter_configuration_for_file_actions")
if "tool.invoke" in settings.api_routes:
    raise RuntimeError("tool_invoke_cannot_be_configured_as_an_http_route")

if "invoice.classify" in settings.api_routes:
    raise RuntimeError("invoice_classification_requires_signed_adapter")

document_root = os.getenv("PACA_SIGNED_DOCUMENT_ROOT")
if os.getenv("PACA_INVOICE_POLICY_SHA256") == INFERENCE_POLICY and not document_root:
    raise RuntimeError("invoice classification requires immutable signed features")
if document_root is not None:
    if (
        not document_root or not settings.enforce_ai_application_registry
        or not settings.enforce_enterprise_policy or "document.read" in settings.api_routes
    ):
        raise RuntimeError("invalid_signed_document_configuration")
    validate_document_root(Path(document_root), settings.file_root)
    adapters.append(RegistryRetrievalAdapter(Path(document_root), store, opa))

app = create_app(
    settings=settings,
    store=store,
    opa=opa,
    authenticator=authenticator,
    adapter_router=AdapterRouter(adapters),
)

