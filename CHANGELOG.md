# Changelog

Not every repository change is listed here. This file records user-visible changes as they become part of the main branch.

## Unreleased

- Hardened the LangGraph adapter's checkpoint namespace using host-resolved tenant, principal, and server-controlled thread ownership; protected tool authorization must match the resolved identity.
- Hardened S3 audit export retries by checking the server-returned SHA-256 checksum, COMPLIANCE Object Lock mode, and the configured retention term against the object's server-side modification time.
- Bounded regular-expression evaluation in the experimental legacy policy evaluator with pattern/input limits and a timeout. This does not change the production OPA/Rego policy path.
- Added repository security-reporting guidance and CODEOWNERS routing. Branch-protection enforcement remains a separate repository setting.
