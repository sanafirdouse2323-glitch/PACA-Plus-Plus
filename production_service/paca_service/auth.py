from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import jwt
from jwt.exceptions import InvalidTokenError, PyJWKClientConnectionError, PyJWKClientError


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
        # suspends the subject. Reject ambiguous configuration at startup.
        self._cutoffs: dict[tuple[str, str], int | None] = {}
        try:
            entries = json.loads(subject_cutoffs_json)
        except (TypeError, ValueError, RecursionError):
            raise ValueError("invalid_subject_cutoffs") from None
        if not isinstance(entries, list) or len(entries) > 10000:
            raise ValueError("invalid_subject_cutoffs")
        for entry in entries:
            if not isinstance(entry, list) or len(entry) != 3:
                raise ValueError("invalid_subject_cutoffs")
            tenant, subject, cutoff = entry
            if (
                not all(isinstance(x, str) and x and x == x.strip() for x in (tenant, subject))
                or (cutoff is not None and (type(cutoff) is not int or cutoff < 0))
                or (tenant, subject) in self._cutoffs
            ):
                raise ValueError("invalid_subject_cutoffs")
            self._cutoffs[tenant, subject] = cutoff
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

    def authenticate(self, token: str) -> Principal:
        if not isinstance(token, str) or not token or len(token) > 16384:
            raise AuthenticationError("invalid_bearer_token")
        try:
            # Read the JOSE header before verification, but do not trust it until
            # jwt.decode has verified the signature and the issuer/audience claims.
            header = jwt.get_unverified_header(token)
            signing_key = self.jwks_client.get_signing_key_from_jwt(token)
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
        except (InvalidTokenError, PyJWKClientError, TypeError, ValueError) as exc:
            raise AuthenticationError("invalid_bearer_token") from exc

        # The selected token profile is fixed by trusted server configuration.
        # Never retry another profile when a token fails this profile's checks.
        if self.token_profile == "rfc9068":
            token_type = header.get("typ")
            if not isinstance(token_type, str) or token_type.lower() not in (
                "at+jwt", "application/at+jwt"
            ):
                raise AuthenticationError("invalid_access_token_type")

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
        if self.token_profile == "rfc9068":
            client_id = claims.get("client_id")
            if not isinstance(client_id, str) or not client_id.strip():
                raise AuthenticationError("invalid_client_id")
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
        raw_actor_subject = self._claim(claims, "actor_subject")
        if raw_actor_subject is None and isinstance(claims.get("act"), dict):
            raw_actor_subject = claims["act"].get("sub")
        if raw_actor_subject is not None and (
            not isinstance(raw_actor_subject, str)
            or not raw_actor_subject
            or raw_actor_subject != raw_actor_subject.strip()
            or len(raw_actor_subject) > 256
            or "\x00" in raw_actor_subject
            or raw_actor_subject == subject
        ):
            raise AuthenticationError("invalid_actor_subject_claim")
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
            actor_subject=raw_actor_subject,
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

