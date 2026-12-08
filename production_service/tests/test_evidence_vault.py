from __future__ import annotations

import hashlib

import pytest

from paca_service.evidence_vault import (
    EvidenceVault,
    EvidenceVaultIntegrityError,
    EvidenceVaultUnavailable,
    EvidenceVaultValidationError,
)


KEY = bytes.fromhex("11" * 32)
PLAINTEXT = b"synthetic evidence artifact for PACA++ tests"


def encrypted(vault: EvidenceVault):
    return vault.encrypt(
        tenant_id="tenant-a",
        risk_id="00000000-0000-4000-8000-000000000001",
        mitigation_id="00000000-0000-4000-8000-000000000002",
        evidence_id="00000000-0000-4000-8000-000000000003",
        plaintext=PLAINTEXT,
        content_type="text/plain",
    )


def decrypt(vault: EvidenceVault, blob, **overrides):
    args = {
        "tenant_id": "tenant-a",
        "risk_id": "00000000-0000-4000-8000-000000000001",
        "mitigation_id": "00000000-0000-4000-8000-000000000002",
        "evidence_id": "00000000-0000-4000-8000-000000000003",
        "sha256": blob.sha256,
        "content_type": blob.content_type,
        "content_length": blob.content_length,
        "encryption_key_id": blob.encryption_key_id,
        "nonce": blob.nonce,
        "ciphertext": blob.ciphertext,
    }
    args.update(overrides)
    return vault.decrypt(**args)


def test_evidence_artifact_is_encrypted_and_round_trips():
    vault = EvidenceVault(KEY, "review-key-v1")
    blob = encrypted(vault)

    assert blob.sha256 == hashlib.sha256(PLAINTEXT).hexdigest()
    assert blob.content_length == len(PLAINTEXT)
    assert blob.encryption_key_id == "review-key-v1"
    assert blob.nonce != b"\x00" * 12
    assert blob.ciphertext != PLAINTEXT
    assert PLAINTEXT not in blob.ciphertext
    assert decrypt(vault, blob) == PLAINTEXT


@pytest.mark.parametrize(
    "identity",
    [
        {"tenant_id": "tenant-b"},
        {"risk_id": "00000000-0000-4000-8000-000000000099"},
        {"mitigation_id": "00000000-0000-4000-8000-000000000099"},
        {"evidence_id": "00000000-0000-4000-8000-000000000099"},
    ],
)
def test_evidence_ciphertext_is_bound_to_tenant_and_evidence_identity(identity):
    vault = EvidenceVault(KEY)
    blob = encrypted(vault)
    with pytest.raises(EvidenceVaultIntegrityError, match="authentication failed"):
        decrypt(vault, blob, **identity)


def test_ciphertext_tampering_is_detected():
    vault = EvidenceVault(KEY)
    blob = encrypted(vault)
    altered = blob.ciphertext[:-1] + bytes([blob.ciphertext[-1] ^ 1])
    with pytest.raises(EvidenceVaultIntegrityError, match="authentication failed"):
        decrypt(vault, blob, ciphertext=altered)


def test_digest_content_type_key_id_and_plaintext_length_are_authenticated():
    vault = EvidenceVault(KEY)
    blob = encrypted(vault)
    with pytest.raises(EvidenceVaultIntegrityError):
        decrypt(vault, blob, sha256="0" * 64)
    with pytest.raises(EvidenceVaultUnavailable, match="key ID"):
        decrypt(vault, blob, encryption_key_id="old-key")
    with pytest.raises(EvidenceVaultIntegrityError):
        decrypt(vault, blob, content_type="application/pdf")
    with pytest.raises(EvidenceVaultIntegrityError):
        decrypt(vault, blob, content_length=blob.content_length + 1)


def test_artifact_upload_requires_key_supported_type_and_bounded_bytes():
    disabled = EvidenceVault(None)
    with pytest.raises(EvidenceVaultUnavailable):
        encrypted(disabled)

    vault = EvidenceVault(KEY)
    with pytest.raises(EvidenceVaultValidationError, match="content type"):
        vault.encrypt(
            tenant_id="tenant-a", risk_id="r", mitigation_id="m", evidence_id="e",
            plaintext=PLAINTEXT, content_type="text/html",
        )
    with pytest.raises(EvidenceVaultValidationError, match="1 MiB"):
        EvidenceVault.digest(b"")
    with pytest.raises(EvidenceVaultValidationError, match="1 MiB"):
        EvidenceVault.digest(b"x" * (1_048_576 + 1))


def test_invalid_encryption_key_length_is_rejected():
    with pytest.raises(ValueError, match="32 bytes"):
        EvidenceVault(b"short")
