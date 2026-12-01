"""Shared errors and canonicalization helpers for the prototype hardening layer."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from typing import Any
import json


class HardeningError(RuntimeError):
    """Base error for hardening integration failures."""


class PolicyUnavailable(HardeningError):
    """Policy decision point failed or returned an invalid decision."""


class AuthenticationFailed(HardeningError):
    """A credential failed authentication or required claim validation."""


class IdentityProviderUnavailable(HardeningError):
    """The identity provider/JWKS service is unavailable; authentication cannot be decided."""


class ContextUnavailable(HardeningError):
    """Trusted authorization context could not be established."""


class PermitRejected(HardeningError):
    """A durable execution permit is absent, stale, consumed, or invalid."""


class IdempotencyConflict(HardeningError):
    """An idempotency key was reused for a different operation."""


class EffectOutcomeUnknown(HardeningError):
    """A prior remote operation was claimed but its result cannot be recovered."""


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _digest(value: Any) -> str:
    return sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _validate_identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise ValueError(f"{label} must be a non-empty string of at most 512 characters")
    if any(ord(ch) < 32 for ch in value):
        raise ValueError(f"{label} must not contain control characters")
    return value


def _validate_request_hash(value: str) -> str:
    if (not isinstance(value, str) or len(value) != 64
            or any(ch not in "0123456789abcdef" for ch in value)):
        raise ValueError("request_hash must be a lowercase SHA-256 hex digest")
    return value
