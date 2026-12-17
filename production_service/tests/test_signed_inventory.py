import hashlib
import json
import runpy
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

module = runpy.run_path(str(Path(__file__).parents[1] / "scripts" / "verify_signed_inventory.py"))


@pytest.fixture
def sample(tmp_path):
    signer = Ed25519PrivateKey.generate()
    artifacts = tmp_path / "objects"
    artifacts.mkdir()
    nodes = []
    for name in ("dataset", "model"):
        data = ("synthetic-" + name).encode()
        digest = hashlib.sha256(data).hexdigest()
        (artifacts / digest).write_bytes(data)
        nodes.append({"kind": name, "ref": name, "sha256": digest,
                      "version": "v1", "source": "fixture",
                      "depends_on": ["dataset"] if name == "model" else []})
    entry = {"application_id": str(uuid4()), "provider": "example", "environment": "test",
             "model": "model", "classes": ["internal"], "components": nodes,
             "expires": "2099-01-01T00:00:00Z"}
    raw = json.dumps({"tenant": "test-a", "entries": [entry]}).encode()
    args = {name: tmp_path / name for name in ("manifest", "signature", "trusted_key")}
    args["manifest"].write_bytes(raw)
    args["signature"].write_bytes(signer.sign(module["DOMAIN"] + raw))
    args["trusted_key"].write_bytes(signer.public_key().public_bytes_raw())
    return dict(**args, artifacts=artifacts, tenant="test-a", environment="test",
                expected_sha256=hashlib.sha256(raw).hexdigest())


def test_verified_bytes_only(sample):
    report = module["verify"](**sample)
    assert report["distinct_artifacts"] == 2
    assert report["manifest_sha256"] == sample["expected_sha256"]
    assert "test-a" not in str(report)


@pytest.mark.parametrize("field", ["tenant", "environment", "expected_sha256"])
def test_wrong_scope_or_revision(sample, field):
    sample[field] = "wrong"
    with pytest.raises(ValueError):
        module["verify"](**sample)


@pytest.mark.parametrize("field", ["manifest", "trusted_key", "signature"])
def test_wrong_signature_or_key(sample, field):
    data = sample[field].read_bytes()
    sample[field].write_bytes(bytes([data[0] ^ 1]) + data[1:])
    with pytest.raises(InvalidSignature):
        module["verify"](**sample)


@pytest.mark.parametrize("name", ["dataset", "model"])
def test_tamper_and_missing(sample, name):
    path = sample["artifacts"] / hashlib.sha256(("synthetic-" + name).encode()).hexdigest()
    path.write_bytes(b"changed")
    with pytest.raises(ValueError, match="artifact mismatch"):
        module["verify"](**sample)
    path.unlink()
    with pytest.raises(ValueError, match="artifact missing"):
        module["verify"](**sample)
