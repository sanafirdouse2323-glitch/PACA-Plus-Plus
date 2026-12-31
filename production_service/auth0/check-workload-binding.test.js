"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const {check} = require("./check-workload-binding.js");
const {render} = require("./render-credentials-exchange.js");
function fixture() {
  const audience="https://fixture.invalid/api", namespace="https://fixture.invalid/identity";
  const bindings=[{client_id:"fixture",tenant_id:"alpha",workload_id:"sample",department_id:"ops"}];
  const clients=[{client_id:"fixture",audience,is_first_party:true,scopes:["document:read"],
    metadata:{paca_enabled:"true",paca_tenant_id:"alpha",paca_workload_id:"sample",paca_department_id:"ops"}}];
  const applications=[{tenant_id:"alpha",workload_subject:"sample",department_id:"ops",status:"approved",policy_status:"active"}];
  return [{audience,namespace,bindings,clients,applications,reviewedScopes:{fixture:["document:read"]}},Buffer.from(render(audience,namespace,bindings))];
}
test("reviewed fixture agrees with the deployed export",()=>{
  assert.deepEqual(check(...fixture()),{attention_required:false,issues:[]});
});
for (const [name, mutate] of Object.entries({
  missingScopeReview:x=>delete x.reviewedScopes,
  missingClient:x=>x.reviewedScopes.other=["file:read"],
  prematureInvoice:x=>x.clients[0].scopes.push("invoice:classify"),
  duplicateScope:x=>x.clients[0].scopes.push("document:read"),
  substitutedScope:x=>x.clients[0].scopes=["document:write"],
  invalidScope:x=>x.clients[0].scopes=[null],
  pending:x=>x.applications[0].status="pending",
  revoked:x=>x.applications[0].status="revoked",
  draft:x=>x.applications[0].policy_status="draft",
  foreign:x=>x.applications[0].tenant_id="beta",
  duplicate:x=>x.applications.push(x.applications[0]),
  missing:x=>x.bindings=[],
  stale:x=>x.clients[0].scopes=[],
  metadata:x=>x.clients[0].metadata={},
  department:x=>x.applications[0].department_id="foreign",
  audience:x=>x.clients[0].audience="https://fixture.invalid/opa",
  extra:x=>x.clients.push({...x.clients[0],client_id:"other"}),
  source:(_,s)=>s.fill(0)
})) test("reject "+name,()=>{
  const pair=fixture(); mutate(...pair);
  const r=check(...pair);
  assert.equal(r.attention_required,true);
  assert.doesNotMatch(JSON.stringify(r),/fixture|alpha|sample/);
});
