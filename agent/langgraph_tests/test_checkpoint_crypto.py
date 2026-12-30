from __future__ import annotations

import base64
import json

import pytest

from agent.checkpoint_crypto import CheckpointCryptoError, PACACheckpointSerializer


def test_checkpoint_payload_encryption_rejects_plaintext_and_tampering():
    codec = PACACheckpointSerializer("new", {"new": b"a" * 32})
    value = {"message": "confidential checkpoint fixture"}
    tag, blob = codec.dumps_typed(value)
    assert tag == "paca-aes256gcm-v1:new:msgpack"
    assert b"confidential checkpoint fixture" not in blob
    assert codec.dumps_typed(value)[1] != blob
    assert codec.loads_typed((tag, blob)) == value
    with pytest.raises(CheckpointCryptoError):
        codec.loads_typed(("msgpack", blob))
    with pytest.raises(CheckpointCryptoError):
        codec.loads_typed((tag, blob[:-1] + bytes([blob[-1] ^ 1])))
    with pytest.raises(CheckpointCryptoError):
        codec.loads_typed((tag.replace(":msgpack", ":bytes"), blob))
    with pytest.raises(CheckpointCryptoError):
        PACACheckpointSerializer("new", {"new": b"b" * 32}).loads_typed((tag, blob))


def test_rotation_requires_retained_old_key_and_writes_only_active_key():
    old = PACACheckpointSerializer("old", {"old": b"o" * 32})
    old_payload = old.dumps_typed(None)
    rotated = PACACheckpointSerializer("new", {"old": b"o" * 32, "new": b"n" * 32})
    assert rotated.loads_typed(old_payload) is None
    assert rotated.dumps_typed(None)[0] == "paca-aes256gcm-v1:new:null"
    with pytest.raises(CheckpointCryptoError):
        PACACheckpointSerializer("new", {"new": b"n" * 32}).loads_typed(old_payload)


def test_keyring_file_requires_explicit_valid_distinct_keys(tmp_path):
    path = tmp_path / "keyring.json"
    with pytest.raises(CheckpointCryptoError):
        PACACheckpointSerializer.from_file(path)
    path.write_text(json.dumps({"active": "v1", "keys": {
        "v1": base64.b64encode(b"x" * 32).decode(),
    }}))
    codec = PACACheckpointSerializer.from_file(path)
    assert codec.loads_typed(codec.dumps_typed("payload")) == "payload"
    path.write_text('{"active":"v1","active":"v2","keys":{}}')
    with pytest.raises(CheckpointCryptoError):
        PACACheckpointSerializer.from_file(path)
    with pytest.raises(CheckpointCryptoError):
        PACACheckpointSerializer("v1", {"v1": b"x" * 32, "v2": b"x" * 32})


def test_persistent_adapter_refuses_unencrypted_serializer():
    from agent.langgraph_adapter import build_paca_langgraph_agent

    class PersistentSaver:
        serde = None

    with pytest.raises(ValueError, match="langgraph_encrypted_checkpoint_serializer_required"):
        build_paca_langgraph_agent(
            model=None, paca_client=None, operations=[], checkpointer=PersistentSaver(),
            store=None, operation_ledger=None,
            thread_identity_resolver=lambda _config: ("tenant", "principal", "thread"),
        )


def test_coordinate_binding_rejects_valid_ciphertext_substitution():
    codec = PACACheckpointSerializer("v1", {"v1": b"k" * 32})
    original = codec.seal({"metadata": "private"}, b"thread-a/checkpoint-a")
    assert codec.open(original, b"thread-a/checkpoint-a") == {"metadata": "private"}
    with pytest.raises(CheckpointCryptoError):
        codec.open(original, b"thread-b/checkpoint-a")
    with pytest.raises(CheckpointCryptoError):
        codec.open(original, b"thread-a/checkpoint-b")
