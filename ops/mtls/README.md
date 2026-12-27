# PACA++ production mTLS rotation

Scope is the private gateway and OPA pair only. Use the canonical GitHub repository
sanafirdouse2323-glitch/PACA-Plus-Plus, project 27fec568-776a-44aa-b58f-2f1c6f12f9f1,
production 067db31f-f9bc-4266-88aa-f3b0f22c42b1. Match both service IDs in paca_rotate.py.
The helper is offline. It contains no cloud credentials. Use Python 3.11+ and
cryptography >=42 from a trusted runtime. Never send a private plan to chat or logs.

## Controller procedure

1. Read the current Railway service configs and deployment records. Require matching
   successful main revisions, no pending work or partial rotation, OPA private name
   opa, API health path /readyz/enforcement and exactly one API predeploy command.
   Compare with the last successful rotation. Record rollback deployment IDs privately.
   Do not start while an unrelated change is pending. Keep Auth0 and alerts unchanged.
2. Run python3 rehearse.py locally. Import paca_rotate and call plan(api_start,
   api_pre, opa_start) with the unchanged strings. A local controller may instead
   use --pipe-plan with JSON stdin and captured stdout through an anonymous pipe.
   Never print the steps. Only the leaf private keys enter the matching service's
   encrypted variables. Issuer keys are discarded. Replace trust as a pair each time.
3. For each ordered [serviceId, variables, configuration] stage the variables
   and update_service configuration together. Check the exact diff before committing
   only this stage. Abort if any other pending work exists. Wait for success on the
   same revision before advancing. Keep automatic readiness and predeploy gates.
   Do not deploy both sides simultaneously. The four states are:

   | Phase | OPA trusts | Gateway trusts | Active identities |
   | --- | --- | --- | --- |
   | 1 | both clients | old server | both old |
   | 2 | both clients | both servers | new gateway, old server |
   | 3 | new client | both servers | both new |
   | 4 | new client | new server | both new |

   PACA_NEXT_CLIENT_CA and PACA_NEXT_SERVER_CA contain public certificates only.
   They are ignored by the restored commands and overwritten at the next renewal.
4. At the end inspect fresh Railway logs for successful enforcement readiness,
   expected policy allow/deny and two-way tenant rollback, authenticated OPA
   responses and no new credential errors. Record only IDs, times, fingerprints
   and status. Keep independent approval pending. No manual Auth0 exchanges.
5. On failure stop, preserve the last working overlap and report the exact phase.
   Never roll the gateway back to an old client after phase 3 unless OPA dual
   trust is first restored. Never roll OPA back to an old server after phase 4
   unless gateway dual trust is first restored. Restore only known-good paired
   snapshots with matching credentials, never assume a build rollback restores
   variables. If credentials are lost or expired, coordinated recovery is required.
   Do not weaken verification or select an OAuth fallback.
