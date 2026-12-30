"""Fail-closed authenticated encryption for serialized LangGraph payloads.

Keys belong to the trusted host, never the gateway, database, or model.
The secure saver supplies row bindings and serializes the full record.
"""
from __future__ import annotations

import base64
import binascii
import importlib
import json
import os
import re
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
# Install the existing JSON compatibility hook before importing LangGraph.
importlib.import_module("meteorjson")

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer  # noqa: E402

_KEY_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PREFIX = "paca-aes256gcm-v1"
_DOMAIN = b"PACA++/langgraph/checkpoint/v1\x00"


class CheckpointCryptoError(ValueError):
    """Checkpoint data or key configuration failed the encryption contract."""


def strict_serializer() -> JsonPlusSerializer:
    return JsonPlusSerializer(
        pickle_fallback=False, allowed_json_modules=(), allowed_msgpack_modules=(),
    )


class PACACheckpointSerializer:
    """Encrypt all serialized payloads, including pending writes and nulls.

    The type and key identifier are authenticated. No plaintext or pickle
    fallback is permitted. Retained keys are decrypt-only by configuration.
    """

    def __init__(self, active_key_id: str, keys: dict[str, bytes]):
        if (type(active_key_id) is not str or not _KEY_ID.fullmatch(active_key_id)
                or type(keys) is not dict or not 1 <= len(keys) <= 16
                or active_key_id not in keys):
            raise CheckpointCryptoError("checkpoint_keyring_invalid")
        if any(type(k) is not str or not _KEY_ID.fullmatch(k)
               or type(v) is not bytes or len(v) != 32 for k, v in keys.items()):
            raise CheckpointCryptoError("checkpoint_keyring_invalid")
        if len(set(keys.values())) != len(keys):
            raise CheckpointCryptoError("checkpoint_keyring_duplicate_key")
        self._active = active_key_id
        self._keys = {key_id: AESGCM(key) for key_id, key in keys.items()}
        self._serde = strict_serializer()

    @classmethod
    def from_file(cls, path: str | Path) -> PACACheckpointSerializer:
        """Read a bounded keyring from a host-managed read-only secret file."""
        try:
            with Path(path).open("rb") as stream:
                raw = stream.read(8193)
            if len(raw) > 8192:
                raise ValueError("oversized keyring")
            def unique_pairs(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate key")
                    result[key] = value
                return result
            payload = json.loads(raw, object_pairs_hook=unique_pairs)
            if type(payload) is not dict or set(payload) != {"active", "keys"}:
                raise ValueError("invalid keyring fields")
            if type(payload["keys"]) is not dict:
                raise ValueError("invalid key map")
            keys = {key: base64.b64decode(value, validate=True)
                    for key, value in payload["keys"].items()}
            return cls(payload["active"], keys)
        except (OSError, TypeError, ValueError, UnicodeError, binascii.Error):
            raise CheckpointCryptoError("checkpoint_keyring_unavailable_or_invalid") from None

    def dumps_typed(self, obj: Any) -> tuple[str, bytes]:
        return self.seal(obj, b"")

    def seal(self, obj: Any, binding: bytes) -> tuple[str, bytes]:
        """Authenticate caller-supplied immutable storage coordinates."""
        value_type, plaintext = self._serde.dumps_typed(obj)
        if value_type not in {"null", "bytes", "bytearray", "msgpack"}:
            raise CheckpointCryptoError("checkpoint_serializer_type_forbidden")
        tag = f"{_PREFIX}:{self._active}:{value_type}"
        nonce = os.urandom(12)
        ciphertext = self._keys[self._active].encrypt(
            nonce, plaintext, _DOMAIN + tag.encode("ascii") + (b"\x00" + binding if binding else b""),
        )
        return tag, nonce + ciphertext

    def loads_typed(self, data: tuple[str, bytes]) -> Any:
        return self.open(data, b"")

    def open(self, data: tuple[str, bytes], binding: bytes) -> Any:
        if type(data) is not tuple or len(data) != 2:
            raise CheckpointCryptoError("checkpoint_envelope_invalid")
        tag, blob = data
        if type(tag) is not str or len(tag) > 128 or type(blob) is not bytes:
            raise CheckpointCryptoError("checkpoint_envelope_invalid")
        parts = tag.split(":")
        if (len(parts) != 3 or parts[0] != _PREFIX or parts[1] not in self._keys
                or parts[2] not in {"null", "bytes", "bytearray", "msgpack"}
                or len(blob) < 28):
            raise CheckpointCryptoError("checkpoint_envelope_invalid")
        try:
            plain = self._keys[parts[1]].decrypt(
                blob[:12], blob[12:], _DOMAIN + tag.encode("ascii") + (b"\x00" + binding if binding else b""),
            )
        except InvalidTag:
            raise CheckpointCryptoError("checkpoint_authentication_failed") from None
        return self._serde.loads_typed((parts[2], plain))
