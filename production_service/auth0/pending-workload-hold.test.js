"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { onExecuteCredentialsExchange } = require("./pending-workload-hold.js");
const audience = "https://paca-plus-plus-prototype/api";
for (const identifier of [audience, "https://paca-plus-plus-prototype/opa", audience + "-other", undefined]) {
  test("pending workload hold targets only the exact PACA audience: " + identifier, async () => {
    const calls = [];
    await onExecuteCredentialsExchange({
      resource_server: identifier ? { identifier } : undefined,
      client: { is_first_party: true, metadata: { paca_enabled: "true" } },
      request: { body: { audience, paca_enabled: "true" } }
    }, {
      access: { deny: (code) => calls.push(code) },
      accessToken: { setCustomClaim: () => assert.fail("identity claim issued while pending") }
    });
    assert.deepEqual(calls, identifier === audience ? ["invalid_request"] : []);
  });
}
