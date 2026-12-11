# Agent egress isolation: test harness and deployment boundary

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

This harness starts the actual `production_service/compose.yaml` FastAPI service, real OPA and PostgreSQL, plus the synthetic Keycloak realm. It uses a short-lived test CA and a restricted TLS reverse proxy. The API remains on the control-plane and outbound networks and also joins dedicated API/identity ingress networks. Keycloak joins only the identity-ingress network. The proxy joins the API-ingress, identity-ingress and agent-gateway networks, but not the control-plane, outbound or agent-state networks; it can route to the API and Keycloak without direct access to the gateway database or OPA. The agent is attached only to the agent-gateway and its separate agent-state networks. The separate agent-state PostgreSQL service is not connected to the gateway control plane.

The protected file is placed in the gateway's named file volume and is not mounted into the agent. The agent uses the production `PACAClient` and LangGraph adapter with a deterministic model, PostgreSQL checkpoint/store persistence and a separately permissioned operation ledger. The test verifies the authorized file read, same-tenant wrong-owner denial, cross-tenant denial, wrong-audience denial, no direct agent route to the database/OPA/API/Keycloak/public internet, and an actual `EROFS` response when attempting a root-filesystem write.

The host runner launches a short-lived provisioner using the production API image on the control-plane network. That provisioner obtains a test-only Keycloak token over the internal TLS endpoint and verifies its signature, issuer, audience and token-use claims with the production JWT authenticator and configured JWKS. The host runner then provisions the synthetic owner-scoped resource using the verified tenant/principal claims. The proxy has no host-published port; it is reachable only from the agent's internal Docker network and the control plane. The agent receives no gateway database or OPA credential. The only route from the agent to the production API is the TLS proxy's explicit `/v1/` location; the test token endpoint is exposed through the proxy's `/realms/paca/` location.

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

## 4. Scope and non-claims

A successful CI harness run is evidence for the declared test setup only. It is not a penetration test, production deployment assessment, formal proof, NIST SP 800-207 conformance result, or proof that every possible host effect is mediated.

The former \`production_service/compose.sandbox.yaml\` profile was not the verified harness path. It referenced a missing \`agent/Dockerfile\` and stale gateway environment variables. It is removed from the supported repository path. Use the repository-level \`agent/security_harness/\` only for the scoped synthetic isolation test described above.
