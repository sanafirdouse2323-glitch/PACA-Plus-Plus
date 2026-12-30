from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import jwt
from jwt.exceptions import InvalidTokenError, PyJWKClientConnectionError, PyJWKClientError

from paca_service.config import parse_reviewed_client_bindings, parse_subject_cutoffs_json


class AuthenticationError(ValueError):
    """A presented bearer token is invalid or does not meet this service's claim contract."""


class IdentityProviderUnavailable(RuntimeError):
    """The configured JWKS endpoint could not be reached to verify a token."""


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    roles: tuple[str, ...]
    scopes: tuple[str, ...]
    tools: tuple[str, ...]
    token_id: str | None = None
    department_id: str | None = None
    workload_id: str | None = None
    actor_subject: str | None = None
    # Verified JWT expiry, not part of the stable permit identity digest.
    expires_at: int | None = None
    # Signed OAuth client identity; stable across refreshes, unlike jti.
    client_id: str | None = None
    confirmation_jkt: str | None = None


class JWTAuthenticator:
    """Verify access tokens against one configured issuer and audience.

    The accepted algorithm is deliberately pinned to RS256. Claims are read only
    after signature, issuer, audience, expiry, issue-time and required-claim checks.
    """

    def __init__(
        self,
        issuer: str,
        audience: str,
        jwks_url: str,
        timeout_seconds: float = 5.0,
        jwks_client: Any | None = None,
        token_use_claim: str = "token_use",
        expected_token_use: str = "access",
        claim_namespace: str | None = None,
        subject_cutoffs_json: str = "[]",
        token_profile: str = "oidc",
        reviewed_client_bindings: str = "[]",
    ) -> None:
        if token_profile not in {"oidc", "rfc9068"}:
            raise ValueError("invalid_access_token_profile_configuration")
        if (
            not isinstance(token_use_claim, str)
            or not token_use_claim
            or not token_use_claim.replace("_", "").isalnum()
            or not isinstance(expected_token_use, str)
            or not expected_token_use.strip()
        ):
            raise ValueError("invalid_access_token_profile_configuration")
        # Operator-managed emergency cutoff for this issuer. A null cutoff
        # suspends the subject. Use the standard-library parser shared with the
        # offline deployment helper so both paths enforce the same contract.
        self._cutoffs = parse_subject_cutoffs_json(subject_cutoffs_json)
        self._reviewed_clients = parse_reviewed_client_bindings(reviewed_client_bindings)
        self.issuer = issuer
        self.audience = audience
        self.token_use_claim = token_use_claim
        self.expected_token_use = expected_token_use
        self.claim_namespace = claim_namespace.rstrip("/") if claim_namespace else None
        self.token_profile = token_profile
        self.jwks_client = jwks_client or jwt.PyJWKClient(
            jwks_url,
            cache_jwk_set=True,
            lifespan=300,
            timeout=timeout_seconds,
            cooldown_duration=30,
        )

    def authenticate(self, token: str, *, allow_dpop: bool = False) -> Principal:
        if not isinstance(token, str) or not token or len(token) > 16384:
            raise AuthenticationError("invalid_bearer_token")
        try:
            signing_key = self.jwks_client.get_signing_key_from_jwt(token)
            # Header values are untrusted until the signature is verified below.
            header = jwt.get_unverified_header(token)
            required_claims = ["sub", "exp", "iat", "iss", "aud"]
            if self.token_profile == "rfc9068":
                required_claims.extend(["client_id", "jti"])
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.audience,
                leeway=2,
                options={"require": required_claims},
            )
        except PyJWKClientConnectionError as exc:
            raise IdentityProviderUnavailable("jwks_unavailable") from exc
        except (InvalidTokenError, PyJWKClientError, TypeError, ValueError, OverflowError) as exc:
            raise AuthenticationError("invalid_bearer_token") from exc

        if type(claims["exp"]) not in (int, float):
            raise AuthenticationError("invalid_access_token_expiry")

        if self.token_profile == "rfc9068":
            token_type = header.get("typ")
            if not isinstance(token_type, str) or token_type.lower() not in (
                "at+jwt", "application/at+jwt"
            ):
                raise AuthenticationError("invalid_access_token_type")

        # A signed confirmation claim is usable only on the explicit DPoP
        # request path, which verifies the proof before admitting the principal.
        confirmation_jkt = None
        if "cnf" in claims:
            if not allow_dpop:
                raise AuthenticationError("sender_constrained_token_unsupported")
            cnf = claims["cnf"]
            if (
                not isinstance(cnf, dict) or set(cnf) != {"jkt"}
                or not isinstance(cnf["jkt"], str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{43}", cnf["jkt"])
            ):
                raise AuthenticationError("invalid_dpop_token_binding")
            confirmation_jkt = cnf["jkt"]
        elif allow_dpop:
            raise AuthenticationError("dpop_token_binding_required")

        token_use = self._claim(claims, self.token_use_claim)
        if token_use != self.expected_token_use:
            raise AuthenticationError("wrong_token_use")

        subject = claims.get("sub")
        tenant_id = self._claim(claims, "tenant_id")
        if not isinstance(subject, str) or not subject.strip():
            raise AuthenticationError("invalid_subject")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise AuthenticationError("invalid_tenant_claim")
        token_id = claims.get("jti")
        # RFC 9068 client_id and legacy Auth0 azp are signed client identity.
        # Reject conflicting declarations instead of selecting one silently.
        for name in ("client_id", "azp"):
            if name in claims:
                identifier = claims[name]
                if (
                    not isinstance(identifier, str) or not identifier
                    or identifier != identifier.strip() or len(identifier) > 256
                    or any(ord(char) < 33 or ord(char) > 126 for char in identifier)
                ):
                    raise AuthenticationError("invalid_client_id")
        if "client_id" in claims and "azp" in claims and claims["client_id"] != claims["azp"]:
            raise AuthenticationError("conflicting_client_id_claims")
        client_id = claims.get("client_id", claims.get("azp"))
        if self.token_profile == "rfc9068":
            if not isinstance(token_id, str) or not token_id.strip():
                raise AuthenticationError("invalid_token_id")
        elif token_id is not None and (
            not isinstance(token_id, str) or not token_id.strip()
        ):
            raise AuthenticationError("invalid_token_id")

        if (tenant_id, subject) in self._cutoffs:
            cutoff = self._cutoffs[tenant_id, subject]
            issued = claims["iat"]
            if cutoff is None or type(issued) is not int or issued <= cutoff:
                raise AuthenticationError("invalid_bearer_token")

        roles = self._string_list(self._claim(claims, "roles", []), "roles")
        tools = self._string_list(self._claim(claims, "tools", []), "tools")
        raw_department_id = self._claim(claims, "department_id")
        if raw_department_id is not None and (
            not isinstance(raw_department_id, str)
            or not raw_department_id
            or raw_department_id != raw_department_id.strip()
            or len(raw_department_id) > 128
            or "\x00" in raw_department_id
        ):
            raise AuthenticationError("invalid_department_id_claim")
        raw_workload_id = self._claim(claims, "workload_id")
        if raw_workload_id is not None and (
            not isinstance(raw_workload_id, str)
            or not raw_workload_id
            or raw_workload_id != raw_workload_id.strip()
            or len(raw_workload_id) > 256
            or "\x00" in raw_workload_id
        ):
            raise AuthenticationError("invalid_workload_id_claim")
        # Auth0 uses <client-id>@clients as the machine subject. Its default
        # JWT profile also supplies gty=client-credentials; the RFC 9068
        # profile need not. Reserve the marker for machine identities only.
        # Legacy fixed-identity or metadata-only Actions cannot attest that
        # the reviewed client-to-workload tuple was actually checked.
        binding_name = (
            f"{self.claim_namespace}/workload_binding" if self.claim_namespace else None
        )
        if (
            subject.endswith("@clients")
            or claims.get("gty") == "client-credentials"
            or "workload_binding" in claims
            or (binding_name is not None and binding_name in claims)
        ):
            if (
                not self.claim_namespace or not client_id
                or subject != f"{client_id}@clients"
                or "workload_binding" in claims
                or claims.get(binding_name) != client_id
                or self._reviewed_clients.get(client_id) != (
                    tenant_id, raw_workload_id, raw_department_id,
                )
                or roles != ("user",) or tools
                or any(f"{self.claim_namespace}/{name}" not in claims for name in (
                    "tenant_id", "workload_id", "department_id",
                    self.token_use_claim, "roles", "tools",
                ))
                or "scopes" in claims
                or f"{self.claim_namespace}/scopes" in claims
                or not isinstance(claims.get("scope", ""), str)
            ):
                raise AuthenticationError("reviewed_machine_workload_binding_required")
        # This gateway implements direct bearer-token authorization, not
        # OAuth token-exchange delegation. Merely parsing an actor claim
        # does not bind actor permissions, revocation or permit identity.
        # Reject even null or malformed declarations rather than silently
        # interpreting delegated authority as a direct principal.
        actor_claim = (
            f"{self.claim_namespace}/actor_subject" if self.claim_namespace else None
        )
        if (
            "act" in claims
            or "actor_subject" in claims
            or (actor_claim is not None and actor_claim in claims)
        ):
            raise AuthenticationError("delegated_access_token_unsupported")
        raw_scopes = self._claim(claims, "scopes")
        if raw_scopes is None:
            raw_scopes = claims.get("scope", "")
        if isinstance(raw_scopes, str):
            scopes = tuple(sorted(set(raw_scopes.split())))
        else:
            scopes = self._string_list(raw_scopes, "scopes")
        permissions = self._claim(claims, "permissions")
        if permissions is not None:
            assigned = self._string_list(permissions, "permissions")
            delegated = claims.get("scope", "")
            if not isinstance(delegated, str):
                raise AuthenticationError("invalid_scope_claim")
            scopes = tuple(sorted(set(scopes).intersection(assigned, delegated.split())))
        return Principal(
            subject=subject,
            tenant_id=tenant_id,
            roles=roles,
            scopes=scopes,
            tools=tools,
            token_id=token_id,
            department_id=raw_department_id,
            workload_id=raw_workload_id,
            expires_at=int(claims["exp"]),
            client_id=client_id,
            confirmation_jkt=confirmation_jkt,
        )

    @staticmethod
    def _string_list(value: Any, claim_name: str) -> tuple[str, ...]:
        if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() or len(item) > 128
            for item in value
        ):
            raise AuthenticationError(f"invalid_{claim_name}_claim")
        return tuple(sorted(set(value)))

    def _claim(self, claims: dict[str, Any], name: str, default: Any = None) -> Any:
        """Read one configured namespaced claim without allowing conflicts."""
        plain_present = name in claims
        namespaced_name = f"{self.claim_namespace}/{name}" if self.claim_namespace else None
        namespaced_present = namespaced_name is not None and namespaced_name in claims
        if plain_present and namespaced_present and claims[name] != claims[namespaced_name]:
            raise AuthenticationError(f"conflicting_{name}_claims")
        if namespaced_present:
            return claims[namespaced_name]
        if plain_present:
            return claims[name]
        return default

