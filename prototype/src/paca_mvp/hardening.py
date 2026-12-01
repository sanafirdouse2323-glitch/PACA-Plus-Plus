"""Hardening primitives for PACA++.

This module is a research integration layer, not a turnkey production service.
It provides an OPA REST decision client, explicit trusted-context interfaces,
SQLite-coordinated permit/idempotency/audit state, and fail-closed effect
execution. Real remote effects cannot be made atomic with SQLite: adapters
must use downstream idempotency or transactional APIs for recovery.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.parse import urlparse
import json

from .hardening_core import (
    AuthenticationFailed,
    ContextUnavailable,
    EffectOutcomeUnknown as EffectOutcomeUnknown,
    HardeningError as HardeningError,
    IdempotencyConflict as IdempotencyConflict,
    IdentityProviderUnavailable,
    PermitRejected,
    PolicyUnavailable,
    _canonical_json,
    _digest,
    _validate_identifier,
    _validate_request_hash as _validate_request_hash,
)
from .sqlite_store import SQLitePermitStore as SQLitePermitStore





class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _urlopen_no_redirect(request: Request, timeout: float):
    """Do not forward credentials or protected payloads across HTTP redirects."""
    return build_opener(_NoRedirectHandler()).open(request, timeout=timeout)








@dataclass(frozen=True)
class TrustedPrincipal:
    """Identity claims created only by a verified authentication/context adapter.

    Callers must not build this from untrusted request JSON. Production adapters
    should verify issuer, audience, signature, expiry, tenant and revocation, or
    fetch context from a trusted source. This dataclass itself is not proof of
    identity.
    """
    subject: str
    issuer: str
    audience: str
    claims: Mapping[str, Any]
    authenticated_at: str

    def to_context(self) -> dict[str, Any]:
        for value, label in ((self.subject, "subject"), (self.issuer, "issuer"),
                             (self.audience, "audience")):
            _validate_identifier(value, label)
        return {
            "identity": {
                "subject": self.subject,
                "issuer": self.issuer,
                "audience": self.audience,
                "authenticated_at": self.authenticated_at,
                "claims": dict(self.claims),
            }
        }


class IdentityProvider(Protocol):
    def authenticate(self, credential: str) -> TrustedPrincipal:
        """Validate a credential and return verified claims; never trust decoded-only JWTs."""


class AuthorizationContextProvider(Protocol):
    def get_context(self, principal: TrustedPrincipal,
                    action: str, resource: str) -> Mapping[str, Any]:
        """Fetch resource/tenant/session/risk attributes from trusted sources."""


class OPAClient:
    """Fail-closed client for a named OPA Data API decision.

    Expected Rego decision shape: {"allow": true|false, "policy_version": "...",
    "reason": "..."}; missing allow, malformed JSON, 404, timeout, non-2xx or
    connection errors raise PolicyUnavailable and must never turn into a permit.
    """
    def __init__(self, base_url: str, decision_path: str = "/v1/data/paca/authz/decision",
                 bearer_token: str | None = None, timeout_seconds: float = 2.0,
                 max_request_bytes: int = 1_048_576,
                 policy_version_path: str | None = None):
        parsed = urlparse(base_url)
        loopback_http = parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme != "https" and not loopback_http:
            raise ValueError("OPA base_url must use HTTPS (HTTP is allowed only for loopback development)")
        if (not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment
                or any(part in {".", ".."} for part in parsed.path.split("/"))):
            raise ValueError("invalid OPA base_url")
        if bearer_token is not None and (
            not isinstance(bearer_token, str) or not bearer_token
            or bearer_token.strip() != bearer_token or any(ch.isspace() for ch in bearer_token)
        ):
            raise ValueError("OPA bearer token must be a non-whitespace string without spaces")
        if parsed.scheme == "https" and not bearer_token:
            raise ValueError("remote OPA requires a configured bearer token with this client")
        if (not decision_path.startswith("/v1/data/") or ".." in decision_path
                or "?" in decision_path or "#" in decision_path):
            raise ValueError("decision_path must be a path under OPA /v1/data/ without query/fragment")
        if policy_version_path is None:
            if decision_path.rsplit("/", 1)[-1] != "decision":
                raise ValueError("custom decision paths must specify policy_version_path explicitly")
            parent = decision_path.rsplit("/", 1)[0]
            policy_version_path = parent + "/policy_version"
        if (not policy_version_path.startswith("/v1/data/") or ".." in policy_version_path
                or "?" in policy_version_path or "#" in policy_version_path):
            raise ValueError("policy_version_path must be a path under OPA /v1/data/ without query/fragment")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_request_bytes < 1:
            raise ValueError("max_request_bytes must be positive")
        self.base_url = base_url.rstrip("/")
        self.decision_path = decision_path
        self.policy_version_path = policy_version_path
        self.bearer_token = bearer_token
        self.timeout_seconds = timeout_seconds
        self.max_request_bytes = max_request_bytes

    def get_policy_version(self) -> str:
        """Fetch the active version marker from OPA immediately before effect commit."""
        req = Request(self.base_url + self.policy_version_path,
                      headers={"Accept": "application/json"}, method="GET")
        if self.bearer_token:
            req.add_header("Authorization", "Bearer " + self.bearer_token)
        try:
            with _urlopen_no_redirect(req, timeout=self.timeout_seconds) as response:
                if response.status != 200:
                    raise PolicyUnavailable(f"OPA version query returned HTTP {response.status}")
                raw = response.read(65537)
                if len(raw) > 65536:
                    raise PolicyUnavailable("OPA version response exceeded 64 KiB")
            payload = json.loads(raw.decode("utf-8"))
            version = payload["result"]
            if not isinstance(version, str) or not version.strip():
                raise ValueError("policy version must be a non-empty string")
            return version
        except (HTTPError, URLError, TimeoutError, OSError, UnicodeDecodeError,
                json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise PolicyUnavailable("could not retrieve active OPA policy version") from exc

    def decide(self, request: Mapping[str, Any]) -> dict[str, Any]:
        try:
            body = _canonical_json({"input": dict(request)}).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise PolicyUnavailable("OPA input is not valid canonical JSON") from exc
        if len(body) > self.max_request_bytes:
            raise PolicyUnavailable("OPA input exceeded configured request limit")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.bearer_token:
            headers["Authorization"] = "Bearer " + self.bearer_token
        req = Request(self.base_url + self.decision_path, data=body,
                      headers=headers, method="POST")
        try:
            with _urlopen_no_redirect(req, timeout=self.timeout_seconds) as response:
                if response.status != 200:
                    raise PolicyUnavailable(f"OPA returned HTTP {response.status}")
                raw = response.read(1_048_577)
                if len(raw) > 1_048_576:
                    raise PolicyUnavailable("OPA response exceeded 1 MiB")
        except (HTTPError, URLError, TimeoutError, OSError) as exc:
            raise PolicyUnavailable("OPA decision request failed") from exc
        try:
            payload = json.loads(raw.decode("utf-8"))
            result = payload["result"]
            allow = result["allow"]
            if type(allow) is not bool:
                raise ValueError("allow is not a boolean")
            if allow:
                version = result.get("policy_version")
                if not isinstance(version, str) or not version.strip():
                    raise ValueError("permit decision is missing policy_version")
            return {"allowed": allow, "reason": str(result.get("reason", "opa_decision")),
                    "policy_version": result.get("policy_version"),
                    "decision_id": payload.get("decision_id")}
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise PolicyUnavailable("OPA response is missing a valid decision") from exc





class ProtectedToolAdapter(Protocol):
    """Tool-specific boundary; implementations must validate/canonicalize arguments."""
    def invoke(self, action: str, resource: str, arguments: Mapping[str, Any],
               idempotency_key: str) -> Any:
        """Call the protected tool/API with downstream idempotency if supported."""


class DurablePermitStore(Protocol):
    """Store interface shared by single-host SQLite and multi-host PostgreSQL."""

    def record_event(self, event: str, permit_id: str | None,
                     action: str | None, resource: str | None,
                     details: Mapping[str, Any]) -> None: ...
    def issue(self, action: str, resource: str, request_hash: str, policy_version: str,
              ttl_seconds: float = 30.0, idempotency_key: str | None = None,
              actor: Mapping[str, Any] | None = None) -> str: ...
    def execute(self, permit_id: str, action: str, resource: str, request_hash: str,
                current_policy_version: str, effect: Callable[[], Any],
                idempotency_key: str | None = None,
                pre_effect_check: Callable[[], None] | None = None) -> Any: ...


class GuardedGateway:
    """Composes trusted context, OPA decisions, durable permits, and adapters."""
    def __init__(self, opa: OPAClient, store: DurablePermitStore,
                 identity_provider: IdentityProvider,
                 context_provider: AuthorizationContextProvider):
        self.opa, self.store = opa, store
        self.identity_provider, self.context_provider = identity_provider, context_provider

    def authorize_and_execute(self, credential: str, action: str, resource: str,
                              arguments: Mapping[str, Any], adapter: ProtectedToolAdapter,
                              idempotency_key: str) -> Any:
        _validate_identifier(action, "action")
        _validate_identifier(resource, "resource")
        _validate_identifier(idempotency_key, "idempotency_key")
        if not isinstance(arguments, Mapping):
            raise ValueError("arguments must be a mapping")
        # Authentication and context failures are separated so an API boundary
        # can return the right status and the audit trail never stores credentials.
        try:
            principal = self.identity_provider.authenticate(credential)
            identity_context = principal.to_context()
        except IdentityProviderUnavailable:
            self.store.record_event(
                "identity_provider_unavailable", None, action, resource,
                {"reason": "identity_provider_or_jwks_unavailable"},
            )
            raise
        except Exception as exc:
            self.store.record_event(
                "authentication_failed", None, action, resource,
                {"reason": "credential_verification_failed"},
            )
            raise AuthenticationFailed("credential verification failed") from exc
        try:
            trusted_context = dict(self.context_provider.get_context(principal, action, resource))
            if "identity" in trusted_context:
                raise ContextUnavailable("trusted context service must not override verified identity")
            _canonical_json(trusted_context)
        except Exception as exc:
            self.store.record_event(
                "authorization_context_unavailable", None, action, resource,
                {"actor": {"subject": principal.subject, "issuer": principal.issuer,
                           "audience": principal.audience},
                 "reason": "trusted_context_retrieval_failed"},
            )
            raise ContextUnavailable("trusted authorization-context retrieval failed") from exc
        context = {**trusted_context, **identity_context}
        request = {"principal": identity_context["identity"], "action": action,
                   "resource": resource, "arguments": dict(arguments), "context": context}
        try:
            decision = self.opa.decide(request)
        except PolicyUnavailable:
            self.store.record_event(
                "policy_decision_failed", None, action, resource,
                {"actor": {"subject": principal.subject, "issuer": principal.issuer,
                           "audience": principal.audience},
                 "reason": "policy_decision_unavailable"},
            )
            raise
        # Exclude volatile JWT timestamps and authentication-observation time from
        # the idempotency fingerprint, while retaining identity and authorization
        # claims that can change the policy outcome.
        stable_identity = dict(identity_context["identity"])
        stable_identity.pop("authenticated_at", None)
        stable_claims = dict(stable_identity.get("claims", {}))
        for temporal_claim in ("exp", "iat", "nbf", "jti"):
            stable_claims.pop(temporal_claim, None)
        stable_identity["claims"] = stable_claims
        stable_request = dict(request)
        stable_request["principal"] = stable_identity
        stable_context = dict(context)
        stable_context["identity"] = stable_identity
        stable_request["context"] = stable_context
        request_hash = _digest(stable_request)
        if not decision["allowed"]:
            self.store.record_event(
                "authorization_denied", None, action, resource,
                {"actor": {"subject": principal.subject, "issuer": principal.issuer,
                           "audience": principal.audience},
                 "reason": decision["reason"], "request_hash": request_hash,
                 "decision_id": decision.get("decision_id")},
            )
            raise PermitRejected("OPA denied the operation")
        actor = {"subject": principal.subject, "issuer": principal.issuer,
                 "audience": principal.audience}
        # Do not issue/return even an idempotent result if the policy changed
        # between the decision call and this point.
        try:
            active_version = self.opa.get_policy_version()
        except PolicyUnavailable:
            self.store.record_event(
                "authorization_aborted", None, action, resource,
                {"actor": actor, "reason": "policy_version_unavailable",
                 "decision_policy_version": decision["policy_version"]},
            )
            raise
        if active_version != decision["policy_version"]:
            self.store.record_event(
                "authorization_aborted", None, action, resource,
                {"actor": actor, "reason": "policy_version_changed",
                 "decision_policy_version": decision["policy_version"],
                 "active_policy_version": active_version},
            )
            raise PermitRejected("stale policy: active OPA policy version changed after authorization")
        permit_id = self.store.issue(action, resource, request_hash,
                                     decision["policy_version"], idempotency_key=idempotency_key,
                                     actor=actor)
        # Adapter must make this downstream key durable/idempotent or provide a
        # reconciliation API. Local authorization cannot make arbitrary APIs atomic.
        # Re-read the live marker inside the durable store's final pre-effect
        # section. This narrows the OPA bundle-reload race; it cannot make a policy
        # reload and arbitrary remote side effect an atomic transaction. Production
        # rollouts must coordinate policy revisions with protected effects.
        def verify_active_policy() -> None:
            # Re-authenticate the exact credential immediately before the protected
            # effect. This rechecks token expiry/signature under the configured IdP.
            try:
                current_principal = self.identity_provider.authenticate(credential)
            except (AuthenticationFailed, IdentityProviderUnavailable):
                raise
            except Exception as exc:
                raise AuthenticationFailed("credential could not be revalidated before effect") from exc

            current_identity_context = current_principal.to_context()
            current_identity = dict(current_identity_context["identity"])
            current_identity.pop("authenticated_at", None)
            current_claims = dict(current_identity.get("claims", {}))
            for temporal_claim in ("exp", "iat", "nbf", "jti"):
                current_claims.pop(temporal_claim, None)
            current_identity["claims"] = current_claims
            if _canonical_json(current_identity) != _canonical_json(stable_identity):
                raise PermitRejected("authenticated identity or stable claims changed before effect")

            # Roles, owner mapping, capabilities, tenant association and current
            # suspension are volatile authorization inputs. Query them again;
            # any change causes this permit to be rejected and a new request is
            # required so authorization and request fingerprints cannot be mixed.
            try:
                current_trusted_context = dict(
                    self.context_provider.get_context(current_principal, action, resource)
                )
                if "identity" in current_trusted_context:
                    raise ContextUnavailable(
                        "trusted context service must not override verified identity"
                    )
                _canonical_json(current_trusted_context)
            except ContextUnavailable:
                raise
            except Exception as exc:
                raise ContextUnavailable(
                    "trusted authorization context could not be revalidated before effect"
                ) from exc
            if _canonical_json(current_trusted_context) != _canonical_json(trusted_context):
                raise PermitRejected(
                    "trusted authorization context changed before effect; submit a new request"
                )

            # Re-run the policy decision on the refreshed authenticated identity
            # and trusted context. This is a final authorization check, not an
            # atomic transaction with OPA: deployment must still coordinate policy
            # and context changes with effects.
            current_context = {**current_trusted_context, **current_identity_context}
            current_request = {
                "principal": current_identity_context["identity"],
                "action": action,
                "resource": resource,
                "arguments": dict(arguments),
                "context": current_context,
            }
            current_stable_request = dict(current_request)
            current_stable_request["principal"] = current_identity
            current_stable_context = dict(current_context)
            current_stable_context["identity"] = current_identity
            current_stable_request["context"] = current_stable_context
            if _digest(current_stable_request) != request_hash:
                raise PermitRejected("authorization inputs changed before effect")

            current_decision = self.opa.decide(current_request)
            if not current_decision["allowed"]:
                raise PermitRejected("current authorization policy denied the operation")
            active_version = self.opa.get_policy_version()
            if (active_version != decision["policy_version"]
                    or current_decision["policy_version"] != decision["policy_version"]):
                raise PermitRejected(
                    "stale policy: active OPA policy version changed after authorization"
                )

        return self.store.execute(
            permit_id, action, resource, request_hash, decision["policy_version"],
            lambda: adapter.invoke(action, resource, arguments, idempotency_key),
            idempotency_key=idempotency_key,
            pre_effect_check=verify_active_policy,
        )
