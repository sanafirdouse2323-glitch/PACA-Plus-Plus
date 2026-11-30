# Agent egress isolation: test harness and deployment boundary

## 1. Purpose

An agent host must not have alternate network, filesystem or database paths that allow it to perform protected effects without the configured authorization path. Application-level tool registration is insufficient when the host can also open raw sockets, invoke subprocesses or access protected resources directly.

This repository contains a **test harness** for one Docker network topology. It is not a production sandbox, a complete host-hardening solution or evidence that arbitrary deployments are bypass-proof.

## 2. What the repository actually tests

Run the harness from the repository root:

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

The harness validates only the network/container configuration and probe paths it creates. The gateway, database and downstream API are test services. The test does not run the production FastAPI gateway, a live identity provider, a customer tool adapter or a customer host application.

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
