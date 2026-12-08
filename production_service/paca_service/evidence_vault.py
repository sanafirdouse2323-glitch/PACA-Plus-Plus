"""Small encrypted evidence-blob helper for the PACA++ prototype.

This protects bytes stored by PACA. It does not prove that an uploader obtained
those bytes from an authentic external source system.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_EVIDENCE_BYTES = 1_048_576
ALLOWED_CONTENT_TYPES = frozenset({
    "application/pdf",
    "application/json",
    "text/plain",
    "image/png",
    "application/octet-stream",
})


class EvidenceVaultUnavailable(RuntimeError):
    """The encryption key is not configured or cannot be used."""


class EvidenceVaultIntegrityError(RuntimeError):
    """Encrypted artifact authentication or plaintext digest verification failed."""


class EvidenceVaultValidationError(ValueError):
    """The artifact input exceeds the supported prototype boundary."""


@dataclass(frozen=True)
class EncryptedEvidenceArtifact:
    sha256: str
    content_type: str
    content_length: int
    encryption_key_id: str
    nonce: bytes
    ciphertext: bytes


class EvidenceVault:
    """AES-256-GCM encryption with tenant/evidence identity bound as AAD."""

    def __init__(self, key: bytes | None, key_id: str = "v1") -> None:
        if key is not None and (not isinstance(key, bytes) or len(key) != 32):
            raise ValueError("evidence encryption key must contain exactly 32 bytes")
        if not isinstance(key_id, str) or not key_id or len(key_id) > 64 or key_id != key_id.strip():
            raise ValueError("evidence encryption key ID must be non-empty trimmed text")
        self._key = key
        self.key_id = key_id

    @property
    def enabled(self) -> bool:
        return self._key is not None

    @staticmethod
    def digest(plaintext: bytes) -> str:
        if not isinstance(plaintext, bytes):
            raise EvidenceVaultValidationError("evidence artifact must be bytes")
        if not 1 <= len(plaintext) <= MAX_EVIDENCE_BYTES:
            raise EvidenceVaultValidationError("evidence artifact must be between 1 byte and 1 MiB")
        return hashlib.sha256(plaintext).hexdigest()

    @staticmethod
    def _aad(
        tenant_id: str, risk_id: str, mitigation_id: str, evidence_id: str,
        sha256: str, content_type: str, key_id: str,
    ) -> bytes:
        values = (tenant_id, risk_id, mitigation_id, evidence_id, sha256, content_type, key_id)
        if any(not isinstance(value, str) or not value or "\x00" in value for value in values):
            raise EvidenceVaultValidationError("evidence artifact identity is invalid")
        return ("PACA-EVIDENCE-ARTIFACT-V1\x00" + "\x00".join(values)).encode("utf-8")

    def encrypt(
        self, *, tenant_id: str, risk_id: str, mitigation_id: str, evidence_id: str,
        plaintext: bytes, content_type: str,
    ) -> EncryptedEvidenceArtifact:
        if self._key is None:
            raise EvidenceVaultUnavailable("evidence artifact encryption is not configured")
        if content_type not in ALLOWED_CONTENT_TYPES:
            raise EvidenceVaultValidationError("unsupported evidence artifact content type")
        digest = self.digest(plaintext)
        nonce = secrets.token_bytes(12)
        aad = self._aad(
            tenant_id, risk_id, mitigation_id, evidence_id,
            digest, content_type, self.key_id,
        )
        ciphertext = AESGCM(self._key).encrypt(nonce, plaintext, aad)
        return EncryptedEvidenceArtifact(
            sha256=digest,
            content_type=content_type,
            content_length=len(plaintext),
            encryption_key_id=self.key_id,
            nonce=nonce,
            ciphertext=ciphertext,
        )

    def decrypt(
        self, *, tenant_id: str, risk_id: str, mitigation_id: str, evidence_id: str,
        sha256: str, content_type: str, content_length: int,
        encryption_key_id: str, nonce: bytes, ciphertext: bytes,
    ) -> bytes:
        if self._key is None:
            raise EvidenceVaultUnavailable("evidence artifact decryption is not configured")
        if encryption_key_id != self.key_id:
            raise EvidenceVaultUnavailable("evidence artifact encryption key ID is unavailable")
        if content_type not in ALLOWED_CONTENT_TYPES:
            raise EvidenceVaultIntegrityError("stored evidence content type is not supported")
        if not isinstance(content_length, int) or not 1 <= content_length <= MAX_EVIDENCE_BYTES:
            raise EvidenceVaultIntegrityError("stored evidence length is invalid")
        if len(nonce) != 12 or not 16 <= len(ciphertext) <= MAX_EVIDENCE_BYTES + 16:
            raise EvidenceVaultIntegrityError("stored evidence ciphertext is invalid")
        aad = self._aad(
            tenant_id, risk_id, mitigation_id, evidence_id,
            sha256, content_type, encryption_key_id,
        )
        try:
            plaintext = AESGCM(self._key).decrypt(nonce, ciphertext, aad)
        except (InvalidTag, ValueError) as exc:
            raise EvidenceVaultIntegrityError("evidence artifact authentication failed") from exc
        if len(plaintext) != content_length or hashlib.sha256(plaintext).hexdigest() != sha256:
            raise EvidenceVaultIntegrityError("evidence artifact digest or length verification failed")
        return plaintext
