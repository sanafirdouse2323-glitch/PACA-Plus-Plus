# Security Policy

## Scope

This repository contains a security-engineering prototype and associated reference components. It is not independently security-assessed, formally verified, standards-certified, or approved for sensitive production deployment.

The production-service gateway is the intended policy-enforcement path. Components under `prototype/`, `compiler/`, and `legacy_policy_engine/` have their own limitations and must not be assumed to inherit production-service security properties. The browser demo is synthetic and does not exercise the production backend.

## Reporting a vulnerability

Please do not disclose suspected vulnerabilities in public issues, discussions, or pull requests.

Use GitHub's **private vulnerability reporting** feature for this repository when it is enabled. If private reporting is unavailable, contact the repository maintainer privately through the repository owner's GitHub profile and include:
- the affected component and commit or release;
- a concise impact description and reproduction steps;
- any relevant logs or proof-of-concept, with secrets and personal data removed.

Do not include live credentials, customer data, or production secrets in a report.

## Response and disclosure

The maintainer will acknowledge and assess reports as availability permits. A fix, advisory, or coordinated disclosure date is not guaranteed. Please allow the maintainer an opportunity to investigate and prepare a fix before public disclosure.

## Supported versions

Security fixes are currently evaluated against the default branch. There is no formal release/support policy yet; do not assume older snapshots or archived code receive security fixes.
