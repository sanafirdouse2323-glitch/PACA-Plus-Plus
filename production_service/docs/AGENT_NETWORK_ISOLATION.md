# Agent network isolation — scope and validation

## Scope

Application-level tool wrappers cannot stop an agent host from using another callback, direct filesystem/database client, subprocess, or network socket. A deployment must enforce isolation outside the model/tool layer and test the actual host and protected effect paths.

`agent/security_harness/compose.yaml` is a reproducible Docker test harness. It places the agent host on an internal gateway-only network, keeps the mock database and downstream service on a separate internal network, and uses a deterministic mock gateway. Run it from the repository root:

```sh
bash agent/security_harness/run.sh
```

The harness checks that its test agent cannot reach the mock database, mock downstream API, protected file mount, writable root filesystem, or the tested public IP, while it can reach the mock gateway. This is test evidence for that harness configuration only. It does not test the production FastAPI gateway, real identity tokens, DNS/IPv6 behavior in every deployment, host-kernel compromise, orchestrator control-plane access, or customer network policy.

## Deprecated artifact

`production_service/compose.sandbox.yaml` is retained for historical reference only. Its environment names and service wiring do not match the current production-service `Settings`/bootstrap contract. Do not use it to deploy an agent or claim that a real agent is isolated. The ordinary `production_service/compose.yaml` is a local evaluation stack; its API has an outbound network and no destination allowlist is configured by that Compose file.

## Requirements for a deployment boundary

For a real deployment, enforce and independently test at least:

- Agent workload has no direct route to databases, OPA, downstream services, cloud metadata, arbitrary internet, or control-plane endpoints; only an authenticated PACA endpoint is reachable.
- No host socket, privileged container, host namespace, writable host mount, shell/subprocess escape path, or ambient service credential is exposed to the agent.
- Gateway egress is limited to explicit, reviewed identity, policy, and effect destinations at the network layer. Hostname checks in application code are not a replacement for egress controls.
- DNS, IPv4/IPv6, redirects, proxy environment variables, retries, and alternate interfaces are tested in the actual runtime/orchestrator.
- The real host's tool registry, callbacks, checkpoint/restart behavior, and error handling cannot fall back to direct effects.

Container network isolation is one defense layer, not a complete sandbox or a claim of NIST compliance. The organization must choose a supported production platform, configure it securely, run host-specific bypass tests, and obtain an independent assessment before making stronger claims.
