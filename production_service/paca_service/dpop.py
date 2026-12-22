"""DPoP proof validation primitives; not wired into the HTTP gateway."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import jwt
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})


class DPoPVerificationError(ValueError):
    """The proof, token binding, or replay admission was rejected."""


class DPoPValidator:
    """Validate a conservative RS256/ES256 DPoP proof profile.

    verify_dpop_proof is a proof-only utility. For resource access,
    verify_bound_proof additionally requires a JKT from a *verified* token
    and an atomic, durable replay admission function. Neither path is wired
    into the current HTTP gateway; it must continue rejecting cnf tokens
    until the resource-server integration and replay storage are deployed.
    """

    def __init__(self, max_clock_skew_seconds: float = 60.0):
        if (
            type(max_clock_skew_seconds) not in (float, int)
            or not 0 < max_clock_skew_seconds <= 300
            or not math.isfinite(max_clock_skew_seconds)
        ):
            raise ValueError("invalid_dpop_clock_skew")
        self.max_clock_skew_seconds = max_clock_skew_seconds

    @staticmethod
    def _b64url(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    def compute_ath(self, access_token: str) -> str:
        return self._b64url(hashlib.sha256(access_token.encode("utf-8")).digest())

    @classmethod
    def _public_key(cls, header: dict[str, Any]) -> tuple[Any, str, str]:
        alg = header.get("alg")
        if alg not in ("RS256", "ES256"):
            raise DPoPVerificationError("unsupported_dpop_algorithm")
        if "crit" in header:
            raise DPoPVerificationError("unsupported_dpop_critical_header")
        jwk = header.get("jwk")
        if not isinstance(jwk, dict):
            raise DPoPVerificationError("missing_dpop_jwk")
        if _PRIVATE_JWK_MEMBERS.intersection(jwk):
            raise DPoPVerificationError("private_dpop_jwk_forbidden")
        if ("alg" in jwk and jwk["alg"] != alg) or (
            "use" in jwk and jwk["use"] != "sig"
        ):
            raise DPoPVerificationError("invalid_dpop_key_algorithm")
        if alg == "RS256" and jwk.get("kty") == "RSA":
            members = ("e", "kty", "n")
            key_parser = RSAAlgorithm
        elif alg == "ES256" and jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
            members = ("crv", "kty", "x", "y")
            key_parser = ECAlgorithm
        else:
            raise DPoPVerificationError("invalid_dpop_key_algorithm")
        if any(not isinstance(jwk.get(name), str) or not jwk[name] for name in members):
            raise DPoPVerificationError("invalid_dpop_public_key")
        try:
            public_jwk = {name: jwk[name] for name in members}
            for name in set(members) - {"kty", "crv"}:
                encoded = public_jwk[name]
                if not _B64URL.fullmatch(encoded):
                    raise ValueError("invalid_encoding")
                decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
                if cls._b64url(decoded) != encoded:
                    raise ValueError("noncanonical_encoding")
                if alg == "RS256" and (not decoded or decoded[0] == 0):
                    raise ValueError("noncanonical_rsa_integer")
            if alg == "ES256" and any(
                len(base64.urlsafe_b64decode(public_jwk[n] + "=")) != 32
                for n in ("x", "y")
            ):
                raise ValueError("invalid_ec_coordinate")
            canonical = json.dumps(public_jwk, sort_keys=True, separators=(",", ":"))
            key = key_parser.from_jwk(canonical)
            if alg == "RS256" and not 2048 <= key.key_size <= 4096:
                raise ValueError("unsupported_rsa_size")
        except (ValueError, TypeError, jwt.PyJWTError) as exc:
            raise DPoPVerificationError("invalid_dpop_public_key") from exc
        return key, alg, cls._b64url(hashlib.sha256(canonical.encode("utf-8")).digest())

    @staticmethod
    def _uri(value: str, *, proof: bool) -> tuple[str, str, int, str]:
        if (
            not isinstance(value, str) or not value
            or any(ord(ch) <= 32 or ord(ch) == 127 for ch in value)
            or "\\" in value
            or (proof and ("?" in value or "#" in value))
        ):
            raise DPoPVerificationError("invalid_dpop_htu")
        try:
            parsed = urlsplit(value)
            scheme = parsed.scheme.lower()
            host = parsed.hostname
            port = parsed.port
            if (
                scheme not in {"http", "https"} or not host
                or parsed.username is not None or parsed.password is not None
                or "%" in host
                or (scheme == "http" and host.lower() not in {"127.0.0.1", "::1", "localhost"})
            ):
                raise ValueError("invalid_uri")
            # Keep path octets and trailing slash exact. The trusted gateway
            # must reconstruct its public target without caller-controlled
            # forwarded host/scheme headers before invoking this utility.
            return scheme, host.lower(), port if port is not None else (
                443 if scheme == "https" else 80
            ), parsed.path or "/"
        except ValueError as exc:
            raise DPoPVerificationError("invalid_dpop_htu") from exc

    def _verify(
        self, dpop_header: str, http_method: str, http_url: str,
        access_token: str | None,
    ) -> tuple[dict[str, Any], str]:
        if not isinstance(dpop_header, str) or not dpop_header or len(dpop_header) > 16384:
            raise DPoPVerificationError("missing_or_oversized_dpop_proof")
        try:
            header = jwt.get_unverified_header(dpop_header)
        except jwt.PyJWTError as exc:
            raise DPoPVerificationError("malformed_dpop_jwt") from exc
        if header.get("typ") != "dpop+jwt":
            raise DPoPVerificationError("invalid_dpop_typ")
        key, alg, jkt = self._public_key(header)
        try:
            payload = jwt.decode(
                dpop_header, key, algorithms=[alg],
                options={"verify_exp": False, "verify_iat": False,
                         "verify_nbf": False, "verify_aud": False},
            )
        except (jwt.PyJWTError, TypeError, ValueError) as exc:
            raise DPoPVerificationError("dpop_signature_invalid") from exc
        iat = payload.get("iat")
        if type(iat) is not int:
            raise DPoPVerificationError("missing_dpop_iat")
        now = time.time()
        if not now - self.max_clock_skew_seconds <= iat <= now + self.max_clock_skew_seconds:
            raise DPoPVerificationError("dpop_proof_expired_or_future")
        if not isinstance(http_method, str) or payload.get("htm") != http_method:
            raise DPoPVerificationError("dpop_htm_mismatch")
        htu = payload.get("htu")
        if not isinstance(htu, str) or not htu:
            raise DPoPVerificationError("dpop_missing_htu")
        if self._uri(htu, proof=True) != self._uri(http_url, proof=False):
            raise DPoPVerificationError("dpop_htu_mismatch")
        if access_token is not None:
            ath = payload.get("ath")
            if (
                not isinstance(access_token, str) or not access_token
                or not isinstance(ath, str) or not _B64URL.fullmatch(ath)
                or not hmac.compare_digest(ath, self.compute_ath(access_token))
            ):
                raise DPoPVerificationError("dpop_ath_mismatch")
        jti = payload.get("jti")
        if (
            not isinstance(jti, str) or not jti or len(jti) > 128
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in jti)
        ):
            raise DPoPVerificationError("invalid_dpop_jti")
        return payload, jkt

    def verify_dpop_proof(
        self, dpop_header: str, http_method: str, http_url: str,
        access_token: str | None = None,
    ) -> dict[str, Any]:
        """Check proof integrity only; not sufficient to authorize access."""
        payload, _ = self._verify(dpop_header, http_method, http_url, access_token)
        return payload

    def verify_bound_proof(
        self, dpop_header: str, http_method: str, http_url: str,
        *, access_token: str, expected_jkt: str,
        consume_replay: Callable[[str, str, int], bool],
    ) -> dict[str, Any]:
        """Require proof-of-possession and single-use admission.

        expected_jkt must come from the signed access token's cnf.jkt, never
        from the request header. consume_replay(jkt, jti, expires_at) must
        atomically claim a previously unseen key+proof ID in shared durable
        storage and retain it until expires_at (Unix seconds). Any false
        result or storage error is a denial. Never use a per-process cache
        for a deployment with multiple workers or restarts.
        """
        if not isinstance(expected_jkt, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", expected_jkt):
            raise DPoPVerificationError("invalid_dpop_token_binding")
        if not isinstance(access_token, str) or not access_token:
            raise DPoPVerificationError("dpop_access_token_required")
        payload, jkt = self._verify(dpop_header, http_method, http_url, access_token)
        if not hmac.compare_digest(jkt, expected_jkt):
            raise DPoPVerificationError("dpop_key_binding_mismatch")
        expires_at = math.ceil(payload["iat"] + self.max_clock_skew_seconds) + 1
        try:
            admitted = consume_replay(jkt, payload["jti"], expires_at)
        except Exception:  # noqa: BLE001 - fail closed for any ordinary replay-store failure.
            raise DPoPVerificationError("dpop_replay_store_unavailable") from None
        if admitted is not True:
            raise DPoPVerificationError("dpop_replayed_proof")
        return payload
