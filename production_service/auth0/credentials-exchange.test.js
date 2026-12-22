const { test } = require("node:test");
const assert = require("node:assert/strict");
const { onExecuteCredentialsExchange } = require("./credentials-exchange.js");
const audience = "https://paca.test/api";
const ns = "https://paca.test/claims";

function event(clientId = "client-a", tenant = "tenant-a", workload = "workload-a") {
  return {
    secrets: { PACA_API_AUDIENCE: audience, PACA_CLAIM_NAMESPACE: ns },
    resource_server: { identifier: audience },
    client: { client_id: clientId, is_first_party: true, metadata: {
      paca_enabled: "true", paca_tenant_id: tenant,
      paca_workload_id: workload, paca_department_id: "department-a"
    }},
  };
}
async function run(e) {
  const claims = {};
  const denials = [];
  await onExecuteCredentialsExchange(e, {
    access: { deny: (...args) => denials.push(args) },
    accessToken: { setCustomClaim: (key, value) => { claims[key] = value; } },
  });
  return { claims, denials };
}
test("approved clients have distinct tenant and workload claims", async () => {
  const a = await run(event());
  const b = await run(event("client-b", "tenant-b", "workload-b"));
  assert.deepEqual(a.denials, []);
  assert.deepEqual(b.denials, []);
  assert.equal(a.claims[ns + "/tenant_id"], "tenant-a");
  assert.equal(b.claims[ns + "/tenant_id"], "tenant-b");
  assert.equal(a.claims[ns + "/workload_id"], "workload-a");
  assert.equal(b.claims[ns + "/workload_id"], "workload-b");
  assert.equal(a.claims[ns + "/department_id"], "department-a");
  assert.equal(a.claims[ns + "/token_use"], "access");
  assert.deepEqual(a.claims[ns + "/roles"], ["user"]);
  assert.deepEqual(a.claims[ns + "/tools"], []);
});
test("OPA and unrelated audiences receive no PACA identity claims", async () => {
  for (const identifier of ["https://paca.test/opa", "https://other.test/api"]) {
    const e = event();
    e.resource_server.identifier = identifier;
    delete e.client.metadata;
    assert.deepEqual(await run(e), { claims: {}, denials: [] });
  }
});
test("missing, disabled and malformed workload metadata fail closed", async () => {
  for (const mutate of [
    e => delete e.client.metadata,
    e => delete e.client.client_id,
    e => e.client.is_first_party = false,
    e => e.client.metadata.paca_enabled = "false",
    e => e.client.metadata.paca_enabled = true,
    e => delete e.client.metadata.paca_tenant_id,
    e => e.client.metadata.paca_tenant_id = " tenant",
    e => e.client.metadata.paca_workload_id = "",
    e => e.client.metadata.paca_department_id = "x".repeat(129),
    e => e.client.metadata.paca_tenant_id = "x".repeat(65),
    e => delete e.secrets.PACA_API_AUDIENCE,
    e => e.secrets.PACA_CLAIM_NAMESPACE = ns + "/",
  ]) {
    const e = event();
    mutate(e);
    const r = await run(e);
    assert.equal(r.denials.length, 1);
    assert.deepEqual(r.claims, {});
  }
});
test("caller-supplied metadata, scope and role never become identity claims", async () => {
  const e = event();
  e.request = { body: { tenant_id: "victim", workload_id: "victim", roles: ["admin"] }};
  e.transaction = { requested_scopes: ["tool:invoke"] };
  e.client.metadata.paca_roles = "admin";
  e.client.metadata.paca_tools = "all";
  const r = await run(e);
  assert.equal(r.claims[ns + "/tenant_id"], "tenant-a");
  assert.deepEqual(r.claims[ns + "/roles"], ["user"]);
  assert.deepEqual(r.claims[ns + "/tools"], []);
  assert.equal(Object.hasOwn(r.claims, ns + "/scopes"), false);
  delete e.client.metadata;
  assert.equal((await run(e)).denials.length, 1);
});
