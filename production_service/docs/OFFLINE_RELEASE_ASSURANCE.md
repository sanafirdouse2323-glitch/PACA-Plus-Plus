# Offline release assurance

Run from production_service in the locked service test environment without hosted credentials.

```sh
python -m pytest -q tests/test_signed_retrieval.py tests/test_internal_monitor.py tests/test_railway_prototype_backup.py
python -m pytest -q -s tests/test_signed_retrieval.py::RetrievalTests::test_offline_release_measurements
```

The second command reports nearest-rank nanosecond percentiles for 100 calls per case after warming the inventory cache. Every call checks its expected result. The ACL is an in-process callback. The measurement excludes inventory signing, network, OPA, storage and concurrent clients. Compare at least five repeated runs on identical runners and retain the commit, lockfile digest, Python version and runner specification. No latency objective has been approved.

## Independent review checklist

| Area | Offline evidence | Still required before a production claim |
| --- | --- | --- |
| Authorization | Wrong tenant, revoked ACL and declaration refresh during retrieval | Two independently authenticated tenants and a real suspension between permit and execution |
| AI data | Output block despite input allow, signed instructions rejected for structured inference | Evaluate natural-language injection and leakage on a separately reviewed corpus with false positives and negatives |
| Provenance | Signed inventory and digest checks before release | Independently verify publisher custody, model and dataset lineage, rotation and rollback |
| Availability and recovery | Reject linked role exports and archives during restore preflight | Prove replica promotion, point-in-time restore and measured downtime and data loss |
| Monitoring | One tenant degrades and recovers while another continues | Rehearse internal detection, containment, recovery and incident closure with correlated events |
| Performance | Synthetic cached retrieval timing with outcome assertions | Concurrent end-to-end throughput and tail latency, reviewed by an independent assessor |

## Isolated recovery rehearsal

Use disposable infrastructure with no route to production. Record the source revision and encrypted backup object version. Verify authenticated decryption and restore into an empty target with separate credentials. Compare database fingerprints, role grants, sequence state and cross-tenant denials. For point-in-time recovery, write two synthetic markers on either side of the target time and require only the first after recovery. During a separate failover exercise, fence the former writer before promoting a replica. Verify a single writer and test authorization again. Record the last durable marker and time to restored service. Abort on any mismatch, preserve sanitized evidence internally and discard the isolated target. No cutover or approval follows automatically.

Inventory comparison observes changes visible to the process. Deployment configuration remains cached until refreshed or restarted. A successful run cannot attest to hosted state. Leave independent sign-off pending.
