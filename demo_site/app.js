
"use strict";

const alertSeed = [
 {id:"ALT-1042",title:"Agent attempted unapproved data export",severity:"critical",signal:"Excessive agency · denied actions",workload:"Customer Support Agent",owner:"Support Engineering",policy:"AI Support · v3 active",time:"2 minutes ago",events:["EVT-82014","EVT-82019","EVT-82023"],actions:["customer.read","customer.export"],reason:"The agent attempted the customer.export tool three times. The active workload policy allows customer.read only; each export request was denied before execution.",finding:"excessive_agency",recommendations:["Review the workload's tool grants and recent change history.","Inspect policy v3 and confirm whether customer.export should remain blocked.","Open an incident and consider suspending the workload if attempts continue."]},
 {id:"ALT-1037",title:"Repeated authorization denials",severity:"high",signal:"Repeated denied actions",workload:"Internal Research Copilot",owner:"Data Science",policy:"Research · v2 active",time:"18 minutes ago",events:["EVT-81970","EVT-81973"],actions:["docs.read"],reason:"Synthetic audit records show repeated authorization denials. This alert does not establish malicious intent, prompt injection, or data disclosure.",finding:"unauthorized_access",recommendations:["Inspect the document ingestion and prompt boundary.","Confirm secret.read is absent from the approved tool set.","Monitor subsequent activity and preserve source records."]},
 {id:"ALT-1029",title:"Repeated authorization denials",severity:"medium",signal:"Repeated denied actions",workload:"Claims Processing Assistant",owner:"Claims Operations",policy:"Claims · v5 active",time:"1 hour ago",events:["EVT-81811","EVT-81812"],actions:["claim.read"],reason:"Synthetic audit records show repeated authorization denials. Data-protection decisions are separate and do not generate this alert type.",finding:"unauthorized_access",recommendations:["Confirm the data-protection rule matches approved handling requirements.","Review redacted audit metadata; do not export raw payloads.","Add a regression test before changing a policy."]}
];
const workloadSeed = [
 {id:"WL-001",name:"Customer Support Agent",team:"Support Engineering",owner:"support.owner.demo",status:"Approved",actions:["customer.read"],model:"support-assistant-v2"},
 {id:"WL-002",name:"Internal Research Copilot",team:"Data Science",owner:"research.owner.demo",status:"Approved",actions:["docs.search","web.fetch"],model:"research-copilot-v1"},
 {id:"WL-003",name:"Claims Processing Assistant",team:"Claims Operations",owner:"claims.owner.demo",status:"Pending review",actions:["claim.read"],model:"claims-agent-v3"}
];
const policySeed = [
 {id:"POL-101",name:"AI Support",workloadId:"WL-001",version:3,state:true,desc:"customer.read only · redact email and phone · block payment cards",actions:["customer.read"],draft:null,previousVersion:null},
 {id:"POL-102",name:"Research",workloadId:"WL-002",version:2,state:true,desc:"docs.search and web.fetch · block credential access",actions:["docs.search","web.fetch"],draft:null,previousVersion:null},
 {id:"POL-103",name:"Claims",workloadId:"WL-003",version:5,state:true,desc:"claim.read only · block payment data outbound",actions:["claim.read"],draft:null,previousVersion:null}
];
let alerts = clone(alertSeed);
let workloads = clone(workloadSeed);
let policies = clone(policySeed);
let selected = alerts[0];
let incidents = [];
let blocked = 7;
let nextWorkload = 4;
let nextIncident = 220;
let nextEvent = 83001;
let auditEvents = [
 {id:"EVT-82023",time:"09:41:22",kind:"DENY · TOOL",severity:"high",summary:"Synthetic customer.export denied by active workload action policy.",ref:"ALT-1042"},
 {id:"EVT-81973",time:"09:25:08",kind:"DENY · IDENTITY",severity:"medium",summary:"Synthetic research request denied after authorization-context evaluation.",ref:"ALT-1037"},
 {id:"EVT-81812",time:"08:58:41",kind:"POLICY · DATA",severity:"medium",summary:"Synthetic claims output passed a configured data-protection rule.",ref:"ALT-1029"}
];

const $ = (selector) => document.querySelector(selector);
function clone(value) { return JSON.parse(JSON.stringify(value)); }
function esc(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"
  })[char]);
}
function toast(message) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.add("show");
  window.setTimeout(() => element.classList.remove("show"), 2300);
}
function record(kind, summary, severity, ref) {
  const item = {
    id:"EVT-" + String(nextEvent++),
    time:new Date().toLocaleTimeString(),
    kind, severity:severity || "medium", summary, ref:ref || "LOCAL"
  };
  auditEvents.unshift(item);
  renderAudit();
  renderOverview();
}
function activePolicy(workloadId) {
  return policies.find((policy) => policy.workloadId === workloadId);
}
function renderOverview() {
  const approved = workloads.filter((workload) => workload.status === "Approved").length;
  const pending = workloads.filter((workload) => workload.status === "Pending review").length;
  const activePolicies = policies.filter((policy) => policy.state).length;
  $("#metricWorkloads").textContent = String(workloads.length).padStart(2, "0");
  $("#metricWorkloadSub").textContent = approved + " approved · " + pending + " pending review";
  $("#metricAlerts").textContent = String(alerts.length).padStart(2, "0");
  $("#metricPolicies").textContent = String(activePolicies).padStart(2, "0");
  $("#metricBlocked").textContent = String(blocked).padStart(2, "0");
  const recent = auditEvents.slice(0, 5);
  $("#overviewActivity").innerHTML = recent.length ? recent.map((event) =>
    '<div class="event-row"><span class="event-time">' + esc(event.time) +
    '</span><div><b class="event-kind">' + esc(event.kind) + '</b><p>' +
    esc(event.summary) + '</p></div><span class="tag ' + esc(event.severity) +
    '">' + esc(event.ref) + '</span></div>'
  ).join("") : '<div class="empty">No activity yet.</div>';
  const coverage = [
    {label:"Approved workloads",value:approved,total:Math.max(workloads.length,1)},
    {label:"Active policies",value:activePolicies,total:Math.max(policies.length,1)},
    {label:"Open alerts",value:alerts.length,total:Math.max(alertSeed.length,1)},
    {label:"Open incidents",value:incidents.filter((item) => item.status === "Open").length,total:Math.max(incidents.length,1)}
  ];
  $("#overviewCoverage").innerHTML = coverage.map((item) => {
    const pct = Math.min(100, Math.round((item.value / item.total) * 100));
    return '<div class="bar-item"><span>' + esc(item.label) +
      '</span><div class="bar-track"><div class="bar-fill" style="width:' + pct +
      '%"></div></div><b>' + item.value + '</b></div>';
  }).join("");
}
function renderAlerts() {
  const filter = $("#severityFilter").value;
  const items = alerts.filter((item) => filter === "all" || item.severity === filter);
  const markup = items.map((item) =>
    '<article class="alert ' + (item.id === selected.id ? "selected" : "") +
    '" data-id="' + esc(item.id) + '" tabindex="0" role="button" aria-label="Investigate ' +
    esc(item.title) + '"><div class="alert-top"><span class="alert-title">' +
    esc(item.title) + '</span><span class="tag ' + esc(item.severity) + '">' +
    esc(item.severity) + '</span></div><p>' + esc(item.workload) + ' · ' +
    esc(item.time) + ' · ' + item.events.length + ' evidence events</p></article>'
  ).join("") || '<div class="empty">No alerts at this severity.</div>';
  $("#alertList").innerHTML = markup;
  $("#alertList2").innerHTML = markup;
  document.querySelectorAll(".alert[data-id]").forEach((element) => {
    element.addEventListener("click", () => selectAlert(element.dataset.id));
    element.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectAlert(element.dataset.id);
      }
    });
  });
}
function selectAlert(id) {
  selected = alerts.find((item) => item.id === id) || alerts[0];
  $("#analysis").classList.add("hide");
  $("#detailTitle").textContent = selected.title;
  $("#alertWhen").textContent = selected.id + " · " + selected.time;
  $("#detailSeverity").textContent = selected.severity.toUpperCase();
  $("#detailSeverity").className = "tag " + selected.severity;
  $("#detailSignal").textContent = selected.signal;
  $("#detailPolicy").textContent = selected.policy;
  $("#workloadName").textContent = selected.workload;
  $("#workloadMeta").textContent =
    "Registered · " + (selected.workload.indexOf("Claims") >= 0 ? "Pending review" : "Approved") +
    " · Owner: " + selected.owner;
  $("#evidence").innerHTML = selected.events.map((eventId) => "<code>" + esc(eventId) + "</code>").join("");
  renderAlerts();
}
function triage() {
  const box = $("#analysis");
  box.classList.remove("hide");
  box.innerHTML =
    '<h3>Illustrative rules-based triage · simulation</h3><p><b>' +
    esc(selected.finding.replace(/_/g, " ")) + " · " + esc(selected.severity) +
    "</b><br>" + esc(selected.reason) + '</p><div class="muted">Cited synthetic evidence</div><div class="evidence">' +
    selected.events.map((eventId) => "<code>" + esc(eventId) + "</code>").join("") +
    '</div><div class="muted">Suggested human review</div><ul class="recs">' +
    selected.recommendations.map((item) => "<li>" + esc(item) + "</li>").join("") +
    '</ul><div class="muted" style="margin-top:10px">No model call or response action occurred. Confidence is not scored in this simulation.</div>';
  record("TRIAGE · LOCAL", "Illustrative triage shown for " + selected.id + ". No model call or response action occurred.", "medium", selected.id);
  toast("Illustrative triage shown; no external action taken.");
}
function page(name) {
  document.querySelectorAll(".nav button[data-page]").forEach((button) => {
    button.classList.toggle("active", button.dataset.page === name);
  });
  document.querySelectorAll(".tabpane").forEach((panel) => {
    panel.classList.toggle("active", panel.id === "pane-" + name);
  });
  const names = {
    overview:"Overview", alerts:"Threat alerts", workloads:"AI workloads",
    policies:"AI policies", incidents:"Incidents", authorize:"Authorization lab",
    "data-lab":"Data protection lab", audit:"Audit trail", assessment:"Evidence & limits"
  };
  const descriptions = {
    overview:"Explore a synthetic AI security operations workspace and the limits of what the prototype demonstrates.",
    alerts:"Investigate suspicious workload behavior using minimized, cited synthetic evidence.",
    workloads:"Review AI application inventory, independent approval and workload access state.",
    policies:"Exercise draft, test, independent review, activation and rollback of synthetic policy versions.",
    incidents:"Walk through human-reviewed incident handling and simulated workload containment.",
    authorize:"Evaluate a protected action against synthetic identity, tenant, workload and policy context.",
    "data-lab":"Try local allow, redact and block handling against synthetic data patterns.",
    audit:"Inspect safe event summaries generated by your interactions in this browser.",
    assessment:"Separate repository-backed implementation evidence from limitations and unproven claims."
  };
  $("#crumb").textContent = names[name];
  $("#title").textContent = name === "overview" ? "AI Security Operations" : names[name];
  $("#subtitle").textContent = descriptions[name];
  if (name === "audit") renderAudit();
}
function renderWorkloads() {
  const html = workloads.map((workload) => {
    let controls = "";
    if (workload.status === "Pending review") {
      controls = '<button class="btn primary" data-workload-action="approve" data-id="' + esc(workload.id) + '">Independent review &amp; approve</button>';
    } else if (workload.status === "Approved") {
      controls = '<button class="btn" data-workload-action="suspend" data-id="' + esc(workload.id) + '">Suspend workload</button><button class="btn" data-workload-action="revoke" data-id="' + esc(workload.id) + '">Revoke</button>';
    } else if (workload.status === "Suspended") {
      controls = '<button class="btn primary" data-workload-action="restore" data-id="' + esc(workload.id) + '">Restore approval</button><button class="btn" data-workload-action="revoke" data-id="' + esc(workload.id) + '">Revoke</button>';
    }
    const css = workload.status === "Approved" ? "medium" :
      (workload.status === "Pending review" ? "high" : "critical");
    return '<article class="work-card"><div style="display:flex;justify-content:space-between;gap:8px;align-items:flex-start"><b>' +
      esc(workload.name) + '</b><span class="tag ' + css + '">' + esc(workload.status) +
      '</span></div><p>Workload ID: ' + esc(workload.id) + '</p><p>Owner: ' +
      esc(workload.team) + ' · ' + esc(workload.owner) + '</p><p>Model: ' +
      esc(workload.model) + '</p><p>Allowed actions: ' + workload.actions.map(esc).join(", ") +
      '</p><div class="action-row">' + controls + "</div></article>";
  }).join("");
  $("#workloads").innerHTML = html;
  document.querySelectorAll("[data-workload-action]").forEach((button) => {
    button.addEventListener("click", () => workloadAction(button.dataset.id, button.dataset.workloadAction));
  });
  populateWorkloadSelect();
  renderOverview();
}
function workloadAction(id, action) {
  const workload = workloads.find((item) => item.id === id);
  if (!workload) return;
  if (action === "approve" && workload.status === "Pending review") {
    workload.status = "Approved";
    record("REGISTRY · APPROVAL", "Independent demo reviewer security.reviewer.demo approved " + workload.name + ".", "medium", id);
    toast("Synthetic workload approved by a separate reviewer.");
  } else if (action === "suspend" && workload.status === "Approved") {
    workload.status = "Suspended";
    record("INCIDENT · CONTAINMENT", "Human-approved local simulation suspended " + workload.name + ".", "high", id);
    toast("Workload suspended in this browser simulation.");
  } else if (action === "restore" && workload.status === "Suspended") {
    workload.status = "Approved";
    record("REGISTRY · RESTORE", "Demo reviewer restored " + workload.name + " to approved state.", "medium", id);
    toast("Synthetic workload restored.");
  } else if (action === "revoke" && workload.status !== "Revoked") {
    workload.status = "Revoked";
    record("REGISTRY · REVOCATION", "Demo reviewer revoked " + workload.name + ".", "critical", id);
    toast("Synthetic workload revoked locally.");
  }
  renderWorkloads();
  renderPolicies();
  renderIncidents();
  renderAudit();
}
function renderPolicies() {
  $("#policies").innerHTML = policies.map((policy) => {
    const draft = policy.draft;
    const workload = workloads.find((item) => item.id === policy.workloadId);
    const progress = draft
      ? "Draft v" + draft.version + " · " + (draft.tested ? "tests passed" : "not tested") +
        " · " + (draft.reviewed ? "independently reviewed" : "review pending")
      : "No draft version";
    let actions = '<button class="btn" data-policy-action="draft" data-id="' + esc(policy.id) +
      '" ' + (draft ? "disabled" : "") + ">Create draft</button>";
    if (draft) {
      actions += '<button class="btn" data-policy-action="test" data-id="' + esc(policy.id) +
        '" ' + (draft.tested ? "disabled" : "") + ">Run simulated policy tests</button>";
      actions += '<button class="btn" data-policy-action="review" data-id="' + esc(policy.id) +
        '" ' + (!draft.tested || draft.reviewed ? "disabled" : "") + ">Independent review</button>";
      actions += '<button class="btn primary" data-policy-action="activate" data-id="' + esc(policy.id) +
        '" ' + (!draft.tested || !draft.reviewed ? "disabled" : "") + ">Activate draft</button>";
    }
    if (policy.previousVersion !== null) {
      actions += '<button class="btn" data-policy-action="rollback" data-id="' + esc(policy.id) +
        '">Rollback to v' + policy.previousVersion + "</button>";
    }
    return '<div class="policy"><div style="display:flex;justify-content:space-between;gap:10px;align-items:center"><b>' +
      esc(policy.name) + " · v" + policy.version + '</b><button class="switch ' +
      (policy.state ? "on" : "") + '" role="switch" aria-checked="' + String(policy.state) +
      '" aria-label="Toggle ' + esc(policy.name) + ' policy" data-policy-toggle="' + esc(policy.id) +
      '"></button></div><p>' + esc(policy.desc) + '</p><p><b>Workload:</b> ' +
      esc(workload ? workload.name : "Unknown workload") + '</p><p><b>Lifecycle:</b> ' +
      (policy.state ? "Active" : "Deactivated") + " · " + esc(progress) +
      '</p><div class="action-row section-gap">' + actions + "</div></div>";
  }).join("");
  document.querySelectorAll("[data-policy-toggle]").forEach((button) => {
    button.addEventListener("click", () => {
      const policy = policies.find((item) => item.id === button.dataset.policyToggle);
      policy.state = !policy.state;
      record("POLICY · " + (policy.state ? "ACTIVATION" : "DEACTIVATION"),
        policy.name + " v" + policy.version + " " + (policy.state ? "activated" : "deactivated") + " in local simulation.", "medium", policy.id);
      renderPolicies();
      renderOverview();
      toast("Policy state changed locally.");
    });
  });
  document.querySelectorAll("[data-policy-action]").forEach((button) => {
    button.addEventListener("click", () => policyAction(button.dataset.id, button.dataset.policyAction));
  });
  renderOverview();
}
function policyAction(id, action) {
  const policy = policies.find((item) => item.id === id);
  if (!policy) return;
  if (action === "draft" && !policy.draft) {
    policy.draft = {version:policy.version + 1,tested:false,reviewed:false,author:"policy.author.demo",reviewer:null};
    record("POLICY · DRAFT", "Created draft v" + policy.draft.version + " for " + policy.name + ".", "medium", id);
  } else if (action === "test" && policy.draft && !policy.draft.tested) {
    policy.draft.tested = true;
    record("POLICY · TEST", "Synthetic allow, deny and data-handling test cases passed for " + policy.name + " draft v" + policy.draft.version + ".", "medium", id);
  } else if (action === "review" && policy.draft && policy.draft.tested && !policy.draft.reviewed) {
    policy.draft.reviewed = true;
    policy.draft.reviewer = "security.reviewer.demo";
    record("POLICY · REVIEW", "Independent reviewer " + policy.draft.reviewer + " approved " + policy.name + " draft v" + policy.draft.version + ".", "medium", id);
  } else if (action === "activate" && policy.draft && policy.draft.tested && policy.draft.reviewed) {
    policy.previousVersion = policy.version;
    policy.version = policy.draft.version;
    policy.state = true;
    policy.draft = null;
    record("POLICY · ACTIVATION", policy.name + " v" + policy.version + " activated after tests and independent review.", "medium", id);
  } else if (action === "rollback" && policy.previousVersion !== null) {
    const prior = policy.version;
    policy.version = policy.previousVersion;
    policy.previousVersion = prior;
    policy.state = true;
    record("POLICY · ROLLBACK", policy.name + " rolled back to v" + policy.version + " in local simulation.", "high", id);
  }
  renderPolicies();
  toast("Policy lifecycle step completed in this browser simulation.");
}
function renderIncidents() {
  if (!incidents.length) {
    $("#incidentList").innerHTML = '<div class="empty">No incidents opened in this session. Investigate an alert and create a local incident to continue.</div>';
    renderOverview();
    return;
  }
  $("#incidentList").innerHTML = incidents.map((incident) => {
    const action = incident.status === "Open"
      ? '<button class="btn primary" data-contain="' + esc(incident.id) + '">Approve simulated containment</button><button class="btn" data-resolve="' + esc(incident.id) + '">Resolve without containment</button>'
      : '<button class="btn" data-resolve="' + esc(incident.id) + '">Close reviewed incident</button>';
    return '<div class="policy"><div style="display:flex;justify-content:space-between;gap:10px"><b>' +
      esc(incident.id) + " · " + esc(incident.alert.title) + '</b><span class="tag ' +
      (incident.status === "Open" ? "high" : "medium") + '">' + esc(incident.status.toUpperCase()) +
      '</span></div><p>Linked alert: ' + esc(incident.alert.id) + " · Workload: " +
      esc(incident.alert.workload) + "</p><p>" + esc(incident.note) +
      '</p><div class="action-row">' + action + "</div></div>";
  }).join("");
  document.querySelectorAll("[data-contain]").forEach((button) => {
    button.addEventListener("click", () => containIncident(button.dataset.contain));
  });
  document.querySelectorAll("[data-resolve]").forEach((button) => {
    button.addEventListener("click", () => resolveIncident(button.dataset.resolve));
  });
  renderOverview();
}
function createIncident(alert) {
  const id = "INC-" + String(nextIncident++);
  incidents.unshift({id,alert,status:"Open",note:"Created locally. A reviewer must explicitly approve any simulated containment."});
  record("INCIDENT · OPEN", "Human-reviewed demo incident opened from " + alert.id + ". No workload suspended.", "high", id);
  renderIncidents();
  page("incidents");
  toast(id + " opened; no containment was performed.");
}
function containIncident(id) {
  const incident = incidents.find((item) => item.id === id);
  if (!incident || incident.status !== "Open") return;
  const workload = workloads.find((item) => item.name === incident.alert.workload);
  if (workload && workload.status === "Approved") workload.status = "Suspended";
  incident.status = "Contained";
  incident.note = "Human reviewer approved local containment. The matching synthetic workload is suspended in this browser only.";
  record("INCIDENT · CONTAINMENT", "Reviewer-approved local containment completed for " + incident.alert.workload + ". No service or API was called.", "critical", id);
  renderWorkloads();renderIncidents();renderAudit();
  toast("Containment simulated. No real workload was affected.");
}
function resolveIncident(id) {
  const incident = incidents.find((item) => item.id === id);
  if (!incident) return;
  incident.status = "Resolved";
  incident.note = "Marked resolved by the demo reviewer. No production incident exists.";
  record("INCIDENT · RESOLUTION", "Demo incident " + id + " marked resolved locally.", "medium", id);
  renderIncidents();renderAudit();toast("Synthetic incident resolved.");
}
function populateWorkloadSelect() {
  const select = $("#simWorkload");
  if (!select) return;
  const current = select.value;
  select.innerHTML = workloads.map((workload) =>
    '<option value="' + esc(workload.id) + '">' + esc(workload.name) + " · " + esc(workload.status) + "</option>"
  ).join("");
  if (workloads.some((workload) => workload.id === current)) select.value = current;
}
function runAuthorization() {
  const workload = workloads.find((item) => item.id === $("#simWorkload").value);
  const action = $("#simAction").value;
  const caller = $("#simCaller").value;
  const resource = $("#simResource").value;
  const argumentText = $("#simArguments").value;
  let argumentsValid = false;
  try {
    const parsedArguments = JSON.parse(argumentText);
    argumentsValid = parsedArguments !== null && typeof parsedArguments === "object" && !Array.isArray(parsedArguments);
  } catch (_error) {
    argumentsValid = false;
  }
  let allow = true;
  let reason = "The synthetic workload is approved, its policy is active, and the requested action is allowed for this caller context.";
  const policy = workload ? activePolicy(workload.id) : null;
  if (!argumentsValid) {allow=false;reason="Operation arguments must be a valid JSON object before authorization can continue.";}\n  else if (!workload) {allow=false;reason="The workload does not exist in this synthetic registry.";}\n  else if (workload.status !== "Approved") {allow=false;reason="The workload is not approved. Pending, suspended and revoked workloads fail closed.";}
  else if (!policy || !policy.state) {allow=false;reason="No active policy is available for this workload; the request is denied.";}
  else if (caller === "other") {allow=false;reason="Tenant context does not match the resource tenant; cross-tenant access is denied.";}
  else if (caller === "peer" && resource === "owned") {allow=false;reason="The same-tenant caller is not the resource owner and has no demonstrated shared-resource grant.";}
  else if (resource === "restricted" && action === "secret.read") {allow=false;reason="The restricted credential-store action is not in the workload's explicit allowlist.";}
  else if (!workload.actions.includes(action) || !policy.actions.includes(action)) {allow=false;reason="The requested action is absent from the workload's active policy allowlist.";}
  if (!allow) blocked++;
  const rows = [
    ["OIDC identity","Synthetic access-token context " + (caller === "other" ? "does not match tenant" : "accepted for this scenario") + "."],
    ["Request arguments",argumentsValid ? "Valid local JSON object." : "Invalid JSON object; fail closed."],
    ["Workload registry",workload ? workload.name + " · " + workload.status : "Unknown workload"],
    ["Tenant / resource scope",caller === "other" ? "DENY · tenant mismatch" : (caller === "peer" && resource === "owned" ? "DENY · owner mismatch" : "Context check completed in simulation")],
    ["OPA / active policy",policy ? policy.name + " v" + policy.version + " · " + (policy.state ? "active" : "inactive") : "No matching active policy"],
    ["Action decision",allow ? "ALLOW · " + action : "DENY · " + action + " · " + reason],
    ["Permit / execution",allow ? "Illustrative bound permit and execution re-check shown; no operation executed." : "No permit issued and no external operation executed."]
  ];
  $("#authResult").className = "result " + (allow ? "allow" : "deny") + " wide";
  $("#authResult").innerHTML = '<h3>' + (allow ? "ALLOW · synthetic request permitted" : "DENY · synthetic request blocked") +
    '</h3><p>' + esc(reason) + '</p><div class="trace">' +
    rows.map((row) => '<div class="trace-row"><b>' + esc(row[0]) + "</b><span>" +
      esc(row[1]) + "</span></div>").join("") + "</div>";
  record(allow ? "ALLOW · ACTION" : "DENY · ACTION",
    (workload ? workload.name : "Unknown workload") + " requested " + action + " · " +
    (allow ? "allowed" : "denied") + " · " + reason, allow ? "medium" : "high",
    workload ? workload.id : "UNKNOWN");
  renderOverview();
  toast(allow ? "Synthetic action allowed; nothing was executed." : "Synthetic request denied before permit issuance.");
}
function luhnValid(value) {
  const digits = value.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0, alternate = false;
  for (let index = digits.length - 1; index >= 0; index--) {
    let number = Number(digits[index]);
    if (alternate) {number *= 2;if (number > 9) number -= 9;}
    sum += number;alternate = !alternate;
  }
  return sum % 10 === 0;
}
function findSensitiveMatches(text, type) {
  if (type === "email") return text.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi) || [];
  if (type === "phone") return (text.match(/(?:\+?\d{1,3}[ .-]?)?(?:\(?\d{3}\)?[ .-]?)\d{3}[ .-]?\d{4}/g) || [])
    .filter((value) => value.replace(/\D/g, "").length >= 10);
  if (type === "credential") return text.match(/\b(?:api[_ -]?key|token|password)\s*[:=]\s*[A-Za-z0-9._-]{8,}\b/gi) || [];
  if (type === "payment_card") return (text.match(/\b(?:\d[ -]?){13,19}\b/g) || []).filter(luhnValid);
  if (type === "pan") return text.match(/\b[A-Z]{5}[0-9]{4}[A-Z]\b/gi) || [];
  return [];
}
function runDlp() {
  const input = $("#dlpInput").value;
  const type = $("#dlpDetector").value;
  const action = $("#dlpAction").value;
  const matches = findSensitiveMatches(input, type);
  let output = input;
  if (matches.length && action === "block") output = "[BLOCKED: sensitive content detected]";
  else if (matches.length && action === "redact") {
    matches.forEach((match) => {output = output.split(match).join("[REDACTED:" + type.toUpperCase() + "]");});
  }
  const box = $("#dlpResult");
  box.className = "result " + (matches.length && action === "block" ? "deny" :
    (matches.length && action === "redact" ? "allow" : "neutral")) + " wide";
  box.innerHTML = '<h3>' + (matches.length ? (action === "block" ? "BLOCKED · " + matches.length + " match(es)" :
    (action === "redact" ? "REDACTED · " + matches.length + " match(es)" : "MATCH FOUND · allowed by selected rule")) :
    "NO MATCH · no action taken") + '</h3><p><b>Detector:</b> ' + esc(type) +
    ' · <b>Policy action:</b> ' + esc(action) + '</p><p><b>Result:</b></p><p style="overflow-wrap:anywhere">' +
    esc(output) + '</p><p class="sim-hint">Original values are not copied into the local audit event.</p>';
  record("DATA · " + action.toUpperCase(), "Synthetic " + type + " inspection: " + matches.length +
    " match(es), action " + action + ".", matches.length && action === "block" ? "high" : "medium", "LOCAL-DLP");
  toast(matches.length ? (action === "block" ? "Synthetic content blocked." :
    (action === "redact" ? "Synthetic content redacted." : "Pattern found; allowed by selected rule.")) :
    "No selected pattern found.");
}
function renderAudit() {
  const filter = $("#auditFilter") ? $("#auditFilter").value : "all";
  const items = auditEvents.filter((item) => filter === "all" || item.kind.indexOf(filter) >= 0);
  $("#auditList").innerHTML = items.map((item) =>
    '<div class="event-row"><span class="event-time">' + esc(item.time) +
    '</span><div><b class="event-kind">' + esc(item.kind) + '</b><p>' +
    esc(item.summary) + '</p></div><span class="tag ' + esc(item.severity) +
    '">' + esc(item.ref) + '</span></div>'
  ).join("") || '<div class="empty">No events match this filter.</div>';
}
function guidedWalkthrough() {
  page("authorize");
  $("#simWorkload").value = "WL-001";$("#simAction").value = "customer.read";
  $("#simCaller").value = "owner";$("#simResource").value = "owned";runAuthorization();
  $("#simCaller").value = "other";$("#simAction").value = "customer.export";runAuthorization();
  page("data-lab");$("#dlpDetector").value = "email";$("#dlpAction").value = "redact";
  $("#dlpInput").value = "Synthetic ticket contact: reviewer@example.test";runDlp();
  const alert = alerts[0];
  incidents.unshift({id:"INC-" + String(nextIncident++),alert,status:"Open",
    note:"Guided walkthrough created this local incident. Containment has not been approved."});
  record("INCIDENT · OPEN","Guided walkthrough opened a synthetic incident for " + alert.id + ". No containment occurred.","high",incidents[0].id);
  renderIncidents();page("overview");renderAll();
  toast("Walkthrough complete: allow, deny, redact and incident-review examples are ready.");
}
function renderAll() {
  renderAlerts();renderWorkloads();renderPolicies();renderIncidents();renderAudit();renderOverview();
  if (selected) selectAlert(selected.id);
}
function resetDemo() {
  alerts=clone(alertSeed);workloads=clone(workloadSeed);policies=clone(policySeed);
  selected=alerts[0];incidents=[];blocked=7;nextWorkload=4;nextIncident=220;nextEvent=83001;
  auditEvents=[
    {id:"EVT-82023",time:"09:41:22",kind:"DENY · TOOL",severity:"high",summary:"Synthetic customer.export denied by active workload action policy.",ref:"ALT-1042"},
    {id:"EVT-81973",time:"09:25:08",kind:"DENY · IDENTITY",severity:"medium",summary:"Synthetic research request denied after authorization-context evaluation.",ref:"ALT-1037"},
    {id:"EVT-81812",time:"08:58:41",kind:"POLICY · DATA",severity:"medium",summary:"Synthetic claims output passed a configured data-protection rule.",ref:"ALT-1029"}
  ];
  $("#severityFilter").value="all";$("#auditFilter").value="all";
  $("#simArguments").value='{"record_id":"CASE-SYN-2048","purpose":"review synthetic support request"}';
  $("#dlpDetector").value="email";$("#dlpAction").value="redact";
  $("#dlpInput").value="Please contact demo.user@example.test about case CASE-SYN-2048.";
  $("#authResult").className="result neutral wide";
  $("#authResult").innerHTML="<h3>Ready to evaluate</h3><p>Select a scenario and run the local authorization walkthrough.</p>";
  $("#dlpResult").className="result neutral wide";
  $("#dlpResult").innerHTML="<h3>Ready to inspect</h3><p>Choose a detector and action, then run the local pattern demonstration.</p>";
  $("#analysis").classList.add("hide");page("overview");renderAll();toast("Demo reset to its synthetic starting state.");
}

document.querySelectorAll(".nav button[data-page]").forEach((button) => button.addEventListener("click", () => page(button.dataset.page)));
document.querySelectorAll("[data-page-jump]").forEach((button) => button.addEventListener("click", () => page(button.dataset.pageJump)));
$("#severityFilter").addEventListener("change", renderAlerts);
$("#triageBtn").addEventListener("click", triage);
$("#runTop").addEventListener("click", () => {page("overview");triage();});
$("#guidedBtn").addEventListener("click", guidedWalkthrough);
$("#incidentBtn").addEventListener("click", () => createIncident(selected));
$("#registerBtn").addEventListener("click", () => {
  const id = "WL-" + String(nextWorkload++).padStart(3, "0");
  const name = "Synthetic Policy Review Agent";
  workloads.push({id,name,team:"Security Research",owner:"new.owner.demo",status:"Pending review",actions:["docs.search"],model:"demo-model-v1"});
  policies.push({id:"POL-" + id.slice(3),name:"Policy Review",workloadId:id,version:1,state:false,
    desc:"docs.search only · awaiting independent policy review",actions:["docs.search"],draft:null,previousVersion:null});
  record("REGISTRY · REGISTRATION","Registered " + name + " as pending review. It cannot execute protected actions until approved.","medium",id);
  renderAll();page("workloads");toast("Synthetic workload registered as pending.");
});
$("#resetBtn").addEventListener("click", resetDemo);
$("#runAuthorization").addEventListener("click", runAuthorization);
$("#runDlp").addEventListener("click", runDlp);
$("#auditFilter").addEventListener("change", renderAudit);
document.querySelectorAll("[data-scenario]").forEach((button) => button.addEventListener("click", () => {
  const scenario = button.dataset.scenario;
  if (scenario === "allow") {$("#simWorkload").value="WL-001";$("#simAction").value="customer.read";$("#simCaller").value="owner";$("#simResource").value="owned";}
  if (scenario === "tenant") {$("#simWorkload").value="WL-001";$("#simAction").value="customer.read";$("#simCaller").value="other";$("#simResource").value="owned";}
  if (scenario === "policy") {$("#simWorkload").value="WL-001";$("#simAction").value="customer.export";$("#simCaller").value="owner";$("#simResource").value="owned";}
  runAuthorization();
}));
document.querySelectorAll("[data-dlp-preset]").forEach((button) => button.addEventListener("click", () => {
  const preset = button.dataset.dlpPreset;
  if (preset === "email") {$("#dlpDetector").value="email";$("#dlpInput").value="Contact synthetic.user@example.test for CASE-SYN-2048.";}
  if (preset === "card") {$("#dlpDetector").value="payment_card";$("#dlpInput").value="Synthetic test payment card 4111 1111 1111 1111.";}
  if (preset === "credential") {$("#dlpDetector").value="credential";$("#dlpInput").value="api_key=demo_test_value_1234567890";}
  if (preset === "pan") {$("#dlpDetector").value="pan";$("#dlpInput").value="Synthetic PAN-like identifier ABCDE1234F.";}
  $("#dlpAction").value="redact";
}));
populateWorkloadSelect();
renderAll();
