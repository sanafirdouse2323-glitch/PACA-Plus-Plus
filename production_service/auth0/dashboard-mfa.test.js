"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { render } = require("./render-dashboard-mfa.js");

test("invalid or absent client ID prevents generating a deployable Action", () => {
  for (const id of [undefined, null, "", "short", "__PACA_DASHBOARD_CLIENT_ID__",
                    "client-abc\n", "a".repeat(129), 'client";42']) {
    assert.throws(() => render(id), /verified public/);
  }
});

test("rendered Action challenges only the exact dashboard client", async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "paca-action-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const target = path.join(directory, "action.cjs");
  fs.writeFileSync(target, render("dashboard-fixture"), { flag: "wx" });
  const { onExecutePostLogin } = require(target);
  const calls = [];
  const api = { multifactor: { enable: (...args) => calls.push(args) } };
  for (const client_id of ["opa-machine", "workload-machine", "dashboard-fixture-2", undefined]) {
    await onExecutePostLogin({ client: { client_id }, request: {
      query: { client_id: "dashboard-fixture" },
    } }, api);
  }
  assert.equal(calls.length, 0);
  await onExecutePostLogin({ client: { client_id: "dashboard-fixture" } }, api);
  assert.deepEqual(calls, [["any", { allowRememberBrowser: false }]]);
  await assert.rejects(onExecutePostLogin({ client: { client_id: "dashboard-fixture" } }, {
    multifactor: { enable() { throw new Error("factor unavailable"); } },
  }), /factor unavailable/);
});
