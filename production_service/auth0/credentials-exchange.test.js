const { test } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const { render } = require("./render-credentials-exchange.js");
const { onExecuteCredentialsExchange } = require("./credentials-exchange.js");
const audience = "https://paca.test/api";
const ns = "https://paca.test/claims";
const opaAudience = "https://paca.test/opa";

function event(clientId = "client-a", tenant = "tenant-a", workload = "workload-a") {
  return {
    configuration: { PACA_API_AUDIENCE: audience },
    secrets: { PACA_CLAIM_NAMESPACE: ns },
    resource_server: { identifier: audience },
    client: { client_id: clientId, is_first_party: true, metadata: {
      paca_enabled: "true", paca_tenant_id: tenant,
      paca_workload_id: workload, paca_department_id: "department-a"
    }},
  };
}
async function run(e, action = onExecuteCredentialsExchange) {
  const claims = {};
  const denials = [];
  await action(e, {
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
  assert.equal(Object.hasOwn(a.claims, ns + "/workload_binding"), false);
  assert.deepEqual(a.claims[ns + "/roles"], ["user"]);
  assert.deepEqual(a.claims[ns + "/tools"], []);
});
test("OPA and unrelated audiences receive no PACA identity claims", async () => {
  for (const identifier of [opaAudience, "https://other.test/api"]) {
    const e = event();
    e.resource_server.identifier = identifier;
    delete e.client.metadata;
    assert.deepEqual(await run(e), { claims: {}, denials: [] });
  }
});
test("missing or invalid PACA audience configuration never denies unrelated audiences", async () => {
  for (const identifier of [opaAudience, "https://other.test/api"]) {
    for (const mutate of [
      e => delete e.configuration.PACA_API_AUDIENCE,
      e => { e.configuration.PACA_API_AUDIENCE = "not-a-https-identifier"; },
      e => { e.configuration.PACA_API_AUDIENCE = ""; },
    ]) {
      const e = event();
      e.resource_server.identifier = identifier;
      mutate(e);
      delete e.client.metadata;
      assert.deepEqual(await run(e), { claims: {}, denials: [] });
    }
  }
});
test("missing or invalid PACA audience configuration emits no identity claims", async () => {
  for (const mutate of [
    e => delete e.configuration.PACA_API_AUDIENCE,
    e => { e.configuration.PACA_API_AUDIENCE = "not-a-https-identifier"; },
    e => { e.configuration.PACA_API_AUDIENCE = "https://other.test/api"; },
  ]) {
    const e = event();
    mutate(e);
    const r = await run(e);
    assert.deepEqual(r, { claims: {}, denials: [] });
    // The PACA gateway separately requires tenant_id and token_use claims.
  }
});
test("missing resource-server identity does not deny unrelated M2M exchanges", async () => {
  const e = event();
  delete e.resource_server;
  delete e.secrets.PACA_CLAIM_NAMESPACE;
  assert.deepEqual(await run(e), { claims: {}, denials: [] });
});
test("missing, disabled and malformed workload metadata fail closed for PACA", async () => {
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
    e => delete e.secrets.PACA_CLAIM_NAMESPACE,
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

const binding = {
  client_id: "client-a", tenant_id: "tenant-a", workload_id: "workload-a",
  department_id: "department-a",
};
function rendered(bindings = [binding]) {
  const context = { exports: {} };
  vm.runInNewContext(render(audience, ns, bindings), context);
  return context.exports.onExecuteCredentialsExchange;
}

test("rendered Action works without tenant Configuration UI or Action secrets", async () => {
  const e = event();
  delete e.configuration;
  delete e.secrets;
  const r = await run(e, rendered());
  assert.deepEqual(r.denials, []);
  assert.equal(r.claims[ns + "/tenant_id"], binding.tenant_id);
  assert.equal(r.claims[ns + "/workload_id"], binding.workload_id);
  assert.equal(r.claims[ns + "/department_id"], binding.department_id);
  assert.equal(r.claims[ns + "/workload_binding"], binding.client_id);
});

test("rendered Action pins audience and namespace despite conflicting runtime configuration", async () => {
  const e = event();
  e.configuration.PACA_API_AUDIENCE = opaAudience;
  e.secrets.PACA_CLAIM_NAMESPACE = "https://wrong.test";
  const action = rendered();
  const r = await run(e, action);
  assert.equal(r.claims[ns + "/tenant_id"], binding.tenant_id);
  assert.equal(Object.hasOwn(r.claims, "https://wrong.test/tenant_id"), false);
  e.resource_server.identifier = opaAudience;
  assert.deepEqual(await run(e, action), { claims: {}, denials: [] });
});

test("rendered Action denies client substitution and metadata drift", async () => {
  const action = rendered();
  for (const mutate of [
    e => { e.client.client_id = "client-b"; },
    e => { e.client.metadata.paca_tenant_id = "tenant-b"; },
    e => { e.client.metadata.paca_workload_id = "workload-b"; },
    e => { e.client.metadata.paca_department_id = "department-b"; },
    e => { e.client.metadata.paca_enabled = "false"; },
  ]) {
    const e = event();
    mutate(e);
    const r = await run(e, action);
    assert.equal(r.denials.length, 1);
    assert.deepEqual(r.claims, {});
  }
});

test("rendered Action isolates two independently reviewed workload bindings", async () => {
  const b = { ...binding, client_id: "client-b", tenant_id: "tenant-b", workload_id: "workload-b" };
  const action = rendered([binding, b]);
  const r = await run(event("client-b", "tenant-b", "workload-b"), action);
  assert.deepEqual(r.denials, []);
  assert.equal(r.claims[ns + "/tenant_id"], "tenant-b");
  assert.equal(r.claims[ns + "/workload_binding"], "client-b");
  assert.equal((await run(event("client-b", "tenant-a", "workload-a"), action)).denials.length, 1);
});

test("renderer rejects incomplete, ambiguous and credential-bearing configuration", () => {
  for (const bindings of [
    null, [], [binding, binding], [binding, { ...binding, client_id: "client-b" }],
    [binding, { ...binding, workload_id: "workload-b" }],
    [{ ...binding, client_secret: "must-not-be-embedded" }],
    [{ ...binding, department_id: "" }],
    [{ ...binding, workload_id: "bad value" }],
  ]) assert.throws(() => render(audience, ns, bindings));
  for (const identifier of ["http://paca.test", "https://user:pass@paca.test", "https://", "https://paca.test?x=y"]) {
    assert.throws(() => render(identifier, ns, [binding]));
  }
  assert.throws(() => render(audience, ns + "/", [binding]));
});


test("active Action comparison rejects static claims, draft changes and binding drift", () => {
  const { compare } = require("./verify-deployed-action.js");
  const config = { audience, namespace: ns, bindings: [binding] };
  const source = Buffer.from(render(audience, ns, [binding]));
  assert.equal(compare(source, config), true);
  assert.equal(compare(Buffer.from('const tenant = "demo-tenant";'), config), false);
  assert.equal(compare(Buffer.concat([source, Buffer.from(" ")]), config), false);
  assert.equal(compare(source, { ...config, audience: opaAudience }), false);
  assert.equal(compare(source, { ...config, namespace: ns + "/other" }), false);
  for (const key of Object.keys(binding)) {
    const changed = { ...binding, [key]: "other" };
    assert.equal(compare(source, { ...config, bindings: [changed] }), false);
  }
  assert.throws(() => compare(Buffer.alloc(0), config));
  assert.throws(() => compare(source, { ...config, bindings: [] }));
});

test("comparison CLI never executes the export or prints sensitive review input", () => {
  const fs = require("node:fs");
  const { spawnSync } = require("node:child_process");
  const path = require("node:path");
  const dir = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "paca-action-test-"));
  try {
    const file = path.join(dir, "active.js");
    function check(bindings, status) {
      const result = spawnSync(process.execPath,
        [require.resolve("./verify-deployed-action.js"), file], {
          encoding: "utf8",
          env: { PACA_API_AUDIENCE: audience, PACA_CLAIM_NAMESPACE: ns,
            PACA_REVIEWED_CLIENT_BINDINGS: bindings },
        });
      assert.equal(result.status, status);
      assert.equal(result.stderr, "");
      assert.equal(JSON.parse(result.stdout).attention_required, status !== 0);
      assert.doesNotMatch(result.stdout, /synthetic-private|client-a|tenant-a/);
    }
    fs.writeFileSync(file, render(audience, ns, [binding]));
    check(JSON.stringify([binding]), 0);
    fs.writeFileSync(file, 'throw new Error("synthetic-private");');
    check(JSON.stringify([binding]), 1);
    check("synthetic-private", 2);
    fs.unlinkSync(file);
    check(JSON.stringify([binding]), 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
