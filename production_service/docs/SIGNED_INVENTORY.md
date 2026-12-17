# Offline model and dataset verification

Run this release check from production_service with the service dependencies installed. Use an isolated read-only workspace. Never run a model or deserialize dataset contents during verification.

1. Have a separate reviewer validate the supplier, provenance records, licenses and collection scope. Obtain the approved SHA-256 of the exact UTF-8 inventory file and the trusted 32-byte Ed25519 public key through a protected channel independent of the artifact store.
2. The reviewer signs the ASCII bytes PACA-inventory-v1 followed by a single zero byte and the exact inventory bytes. Store only the detached 64-byte binary signature with the release. Private keys stay with their custodian.
3. Place every declared artifact in the objects directory under its lowercase SHA-256 filename. Pin the expected tenant, environment and approved revision outside the submitted bundle.

```sh
python -m scripts.verify_signed_inventory \
  --manifest inventory.json --signature inventory.sig \
  --trusted-key /trusted/reviewer.pub --artifacts objects \
  --tenant "$EXPECTED_TENANT" --environment "$EXPECTED_ENVIRONMENT" \
  --expected-sha256 "$APPROVED_INVENTORY_SHA256"
```

Stop release on any failure. Record the verifier commit, CI identity, output and approval reference. Recheck the same bytes immediately before deployment. This digest covers the full signed file, including whitespace. It differs from the per-application declaration digest in governance reports.

A pass confirms a signature and bytes against supplied trust inputs. It cannot establish signer independence, upstream lineage, safety, completeness or that the running workload uses those bytes. The verifier is optional tooling until wired into a protected release gate. A pending inventory with no allowed processing is deliberately insufficient. For hosted models without artifact access, document the gap and obtain separate provider evidence.
