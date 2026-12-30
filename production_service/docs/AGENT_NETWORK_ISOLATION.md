# Agent egress isolation: test harness and deployment boundary

The opt-in [multi-host deployment](MULTI_HOST_HA.md) adds an owner-installed Linux nftables IPv4 default-deny policy on the actual container network namespace before release. This is distinct from either synthetic harness; actual multi-host bypass evidence remains an acceptance gate.

## 1. Purpose

An agent host must not have alternate network, filesystem or database paths that allow it to perform protected effects without the configured authorization path. Application-level tool registration is insufficient when the host can also open raw sockets, invoke subprocesses or access protected resources directly.

This repository contains a **test harness** for one Docker network topology. It is not a production sandbox, a complete host-hardening solution or evidence that arbitrary deployments are bypass-proof.

## 2. What the repository actually tests

The repository now has two distinct Docker harnesses. Do not confuse their evidence.

### 2.1 Synthetic gateway boundary harness

Run the original focused stub-gateway harness from the repository root:

~~~sh
bash agent/security_harness/run.sh
~~~

The harness is defined by \`agent/security_harness/compose.yaml\` and \`agent/security_harness/run.sh\`. Its topology is:

- \`agent-host\` is attached only to the internal \`agent_gateway\` network.
- \`paca-gateway\` is a **test gateway stub**, attached to both \`agent_gateway\` and \`effect_backend\`.
- \`protected-db\` and \`downstream-api\` are synthetic services attached only to \`effect_backend\`.
- The protected fixture file is mounted into the test gateway, not into the agent container.
- The agent container runs as a non-root UID with a read-only root filesystem, dropped capabilities, no-new-privileges and bounded process/memory settings.
- The host client connects to the test gateway over a short-lived test TLS certificate.

The probe attempts direct access to the protected file, root-filesystem writes, PostgreSQL, the downstream API and arbitrary internet egress, while also checking that the declared PACA authorize/execute route remains reachable.

The original harness validates only the network/container configuration and probe paths it creates. Its gateway, database and downstream API are test services. It does not run the production FastAPI gateway, a live identity provider, a customer tool adapter or a customer host application.

### 2.2 Production gateway and isolated LangGraph host

Run the production integration harness from the repository root:

~~~sh
python -m pip install --require-hashes -r production_service/requirements-test.lock
python -m pip install --no-build-isolation --no-deps -e production_service
bash scripts/run-containerized-agent-demo.sh
~~~

This harness starts the actual `production_service/compose.yaml` FastAPI service, real OPA and PostgreSQL, plus the synthetic Keycloak realm. It uses a short-lived test CA and a restricted TLS reverse proxy. The API joins only control-plane, API/identity ingress and effect-ingress networks; the overlay removes its inherited outbound attachment and host-published port. Keycloak joins only the identity-ingress network. The proxy joins the API-ingress, identity-ingress and agent-gateway networks, but not the control-plane, outbound or agent-state networks; it can route to the API and Keycloak without direct access to the gateway database or OPA. The agent is attached only to the agent-gateway and its separate agent-state networks. The separate agent-state PostgreSQL service is not connected to the gateway control plane.

The separate synthetic HTTPS document receiver uses the same built image but a distinct database, role, credentials and isolated networks. The registered `document.update` changes a document from pending to reviewed with an encrypted receipt committed atomically in PostgreSQL. The gateway and receiver share only the dedicated service bearer and envelope signing key, not the receipt key or receiver DB role. The receiver DB is a separate local PostgreSQL instance and named volume with its own owner/runtime identities and effect-data-only network. The runtime cannot reset the document state via SQL: an owner-controlled trigger allows only the forward transition. The acceptance harness requires exactly one durable transition, correlates the gateway execution UUID with the sole receipt and independently authenticates/decrypts the stored result. It probes DNS and actual IP denial to both receiver and upstream DB. The independent instance removes shared-server coupling, but both instances still share one Docker host; this is not cross-host HA. The protected file is placed in the gateway's named file volume and is not mounted into the agent. The agent uses the production `PACAClient` and LangGraph adapter with a deterministic model, PostgreSQL checkpoint/store persistence and a separately permissioned operation ledger. The test verifies the authorized file read, same-tenant wrong-owner denial, cross-tenant denial, wrong-audience denial, no direct agent route to the database/OPA/API/Keycloak/public internet, and an actual `EROFS` response when attempting a root-filesystem write.

The host runner launches a short-lived provisioner using the production API image on the control-plane network. That provisioner obtains a test-only Keycloak token over the internal TLS endpoint and verifies its signature, issuer, audience and token-use claims with the production JWT authenticator and configured JWKS. The host runner then provisions the synthetic owner-scoped resource using the verified tenant/principal claims. The proxy has no host-published port; it is reachable only from the agent's internal Docker network and the control plane. The agent receives no gateway database or OPA credential. The proxy allows only exact authorization and execution POST routes, UUID execution status GET, readiness GET and token POST; query strings and ambiguous normalized paths are rejected.

This is stronger evidence than the stub harness, but it remains one local Docker topology with synthetic identities, test resources and a deterministic model. It does not establish token refresh/revocation, live-model behavior, universal host mediation, production orchestration security or resistance to every possible host/runtime bypass.


## 3. Deployment requirements

A deployment must independently implement and test its own controls:

1. Run the agent in a separately isolated workload with no direct route or credential to protected databases and downstream APIs.
2. Permit egress only to the intended gateway endpoint. Apply host firewall, container-network or Kubernetes NetworkPolicy controls at the layer that actually governs the workload.
3. Keep downstream APIs and databases on networks that are not reachable from the agent workload.
4. Do not mount protected files, Docker sockets, cloud metadata access, privileged host paths or reusable service credentials into the agent container unless explicitly required and reviewed.
5. Keep the gateway's outbound routes and service identities fixed by trusted configuration. Apply egress allow-lists at the gateway as well.
6. Test from inside the deployed agent workload that direct filesystem, database, internal API, public internet, DNS and alternate host paths are denied while the intended gateway path works.
7. Re-test after changes to container runtime, orchestration, mounts, credentials, routes, firewall rules or gateway adapters.

Docker \`internal: true\` is a property of a particular network topology; it is not a general guarantee about host processes, other network attachments, privileged containers, host networking, runtime vulnerabilities or orchestration configuration.

## 4. Reusable Linux/Docker deployment guard

The trusted application host may now use the standard-library-only
`agent.host_boundary` module. Both existing agent harness images use the startup
guard and their agent networks use Docker's isolated internal bridge gateway
mode (Docker Engine support for that mode is required; do not silently fall back
to regular internal bridge mode). The guard checks the effective non-root
identity, all capability sets, no-new-privileges, seccomp, read-only root
filesystem and standard runtime sockets. The app is not started when a check
fails. The isolated startup profile also rejects usable IPv4 and IPv6 default
routes; the owner must still enforce exact peer and egress rules at the host. For a real trusted application image, copy/install the module and use:

~~~dockerfile
ENTRYPOINT ["python", "-m", "agent.host_boundary", "exec", "--"]
CMD ["python", "-m", "your_trusted_app"]
~~~

Keep the image's application, dependencies and entrypoint root-owned and
immutable. Launch on the operator-maintained Linux Docker host with private
namespaces, no published ports, all capabilities dropped, read-only rootfs,
no-new-privileges, default or approved restrictive seccomp, CPU, memory and PID
limits, and an internal bridge created with:

~~~sh
docker network create --driver bridge --internal \
  --opt com.docker.network.bridge.gateway_mode_ipv4=isolated \
  --opt com.docker.network.bridge.gateway_mode_ipv6=isolated paca-runtime-gateway
~~~

Attach only the trusted runtime and its approved gateway/relay peers. Use
separate isolated networks for state/ledger and witness if required; no same
network peers with access to protected systems except the explicitly trusted
gateway/relay. Enforce gateway route, tool authorization and peer egress
allowlists independently. Do not attach the application host to an outbound
network. Only an approved trusted provider relay should be allowed for model
inference; it must not be a general forward proxy.

On the trusted local Docker host the operator creates a protected JSON policy
with these **exact** keys:

- `container_id`: full 64-digit lowercase Docker container ID.
- `image_id`: explicitly pinned local image ID (`sha256:` plus full digest).
- `command`: exact expected application command array, without secrets. The
  entrypoint must remain the declared guard; overriding either is rejected.
- `networks`: object mapping every approved network name to the full IDs of its
  exact approved peers (excluding the application host).
- `mounts`: list of Docker inspect-style objects with `Type`, `Source` for bind
  mounts or `Name` for volumes, `Destination`, and boolean `RW`. Only individual
  read-only regular files beneath approved `/run/paca-...` targets and an
  optional writable named volume at `/run/paca-anchor` are accepted.
- `environment`: complete allowlist of environment variable names (including
  image defaults). Never include gateway DB, OPA, backup/admin credentials or
  unrestricted downstream identities. This is a names-only check, not secret
  validation.

Before launching, create a fresh empty owner-controlled regular file (readable
by the non-root container, not writable there) and bind it read-only to
`/run/paca-startup-gate`. Generate a fresh random 32-byte hex startup nonce
and supply it as `PACA_HOST_STARTUP_NONCE`, allowlisting that variable and
bind in the owner policy. Start the guarded container with no automatic
restart and a restricted writable /tmp tmpfs. The PID-1 guard requires the
gate file to be empty and generates a new challenge on each start. The owner
reads that challenge from the container and re-inspects the same running
container and peers before writing the nonce/challenge pair. The guard waits
for at most 90 seconds, then fails closed unless owner release succeeds:

~~~sh
python -m agent.host_boundary verify-docker /secure/host-policy.json --release-nonce "$nonce" --supervise
~~~

The guard removes its one-time challenge, rechecks kernel controls, removes
the startup nonce from its environment and executes the application. Both
local runners share the owner launcher. A manual restart cannot reuse a
nonempty gate. Recreate with a fresh gate and nonce for each launch.
The optional bounded supervisor, enabled by both local runners, samples the
actual runtime policy and peers with a two-second delay between inspection
rounds, and attempts to stop the workload on drift, timeout or unverifiable
state. The demo has a 300-second supervision budget. A failed stop is an
explicit error requiring operator intervention. This is neither a kernel
firewall nor an uninterrupted attestation; changes between observations may
be missed. Verify-only inspection without release does not admit traffic.

The gate refuses unapproved peers, network attachments, mounts, environment
names, host networking/shared namespaces, capabilities, published ports,
custom DNS overrides, privileged devices and missing resource limits.
It does not run Docker or access credentials from inside the application
container. Never mount the Docker socket there. Apply owner-controlled
orchestration and host firewall rules to prevent post-verification changes;
the startup inspection plus bounded supervision is sampled enforcement evidence, not continuous attestation.
Use a trusted local Docker context (not a remote daemon with unrelated
filesystem). A compromised Docker administrator, trusted relay, gateway,
host kernel or trusted Python application is outside this boundary. Arbitrary
untrusted executable code must run in a separate sandbox without runtime
secrets. The existing tests are not proof of actual customer deployment
isolation.

## 5. Scope and non-claims

For the optional gateway HA trust and host profile, see [GATEWAY_HA.md](GATEWAY_HA.md).

A successful CI harness run is evidence for the declared test setup only. It is not a penetration test, production deployment assessment, formal proof, NIST SP 800-207 conformance result, or proof that every possible host effect is mediated.

The former \`production_service/compose.sandbox.yaml\` profile was not the verified harness path. It referenced a missing \`agent/Dockerfile\` and stale gateway environment variables. It is removed from the supported repository path. Use the repository-level \`agent/security_harness/\` only for the scoped synthetic isolation test described above.
