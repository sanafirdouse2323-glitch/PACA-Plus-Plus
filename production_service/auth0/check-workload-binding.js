"use strict";
// Offline consistency check, not an approval or token issuer. Inputs must be
// sanitized projections from independent operator exports. Never log inputs.
const { render } = require("./render-credentials-exchange.js");
const { compare } = require("./verify-deployed-action.js");

function check({audience, namespace, bindings, clients, applications}, source) {
  const issues = new Set();
  const fail = name => issues.add(name);
  const result = () => ({attention_required: issues.size > 0, issues: [...issues].sort()});
  if (![bindings, clients, applications].every(Array.isArray)) {
    fail("invalid_inventory");
    return result();
  }
  if (bindings.length === 0) fail("no_reviewed_binding");
  const clientIDs = new Set();
  for (const c of clients) {
    if (!c || !c.client_id || clientIDs.has(c.client_id) ||
        c.audience !== audience || !Array.isArray(c.scopes)) {
      fail("invalid_client_inventory");
      continue;
    }
    clientIDs.add(c.client_id);
    if (!c.scopes.length) continue;
    if (c.is_first_party !== true || c.metadata?.paca_enabled !== "true")
      fail("disabled_or_unknown_client");
    const b = bindings.find(x => x?.client_id === c.client_id);
    if (!b) { fail("unbound_grant"); continue; }
    if (!["tenant_id","workload_id","department_id"].every(k =>
      c.metadata?.["paca_" + k] === b[k])) fail("metadata_drift");
    const rows = applications.filter(a => a?.tenant_id === b.tenant_id &&
      a.workload_subject === b.workload_id);
    if (rows.length !== 1 || rows[0].department_id !== b.department_id)
      fail("registry_mismatch");
    else if (rows[0].status !== "approved" || rows[0].policy_status !== "active")
      fail("inactive_application_or_policy");
  }
  if (bindings.some(b => !clients.some(c => c?.client_id === b?.client_id &&
    Array.isArray(c?.scopes) && c.scopes.length))) fail("missing_grant");
  try {
    render(audience, namespace, bindings);
    if (!compare(source, {audience, namespace, bindings})) fail("source_drift");
  } catch { fail("invalid_source_or_binding"); }
  return result();
}
module.exports = {check};
