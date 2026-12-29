"use strict";
const fs = require("node:fs");
const path = require("node:path");

const validId = (value, max) =>
  typeof value === "string" && value.length <= max &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]*$/.test(value);

function validIdentifier(value) {
  if (typeof value !== "string" || value.length > 512 ||
      !/^https:\/\/[^\s?#]+$/.test(value)) return false;
  try {
    const url = new URL(value);
    return Boolean(url.hostname) && !url.username && !url.password;
  } catch {
    return false;
  }
}

function render(audience, namespace, bindings) {
  if (!validIdentifier(audience) || !validIdentifier(namespace) ||
      namespace.endsWith("/") || !Array.isArray(bindings) ||
      bindings.length < 1 || bindings.length > 100) {
    throw new Error("Invalid reviewed PACA deployment configuration");
  }

  const clients = new Set();
  const workloads = new Set();
  const normalized = bindings.map(binding => {
    if (!binding || typeof binding !== "object" || Array.isArray(binding) ||
        Object.keys(binding).sort().join(",") !==
          "client_id,department_id,tenant_id,workload_id" ||
        !validId(binding.client_id, 256) || !validId(binding.tenant_id, 64) ||
        !validId(binding.workload_id, 256) || !validId(binding.department_id, 128)) {
      throw new Error("Invalid reviewed client binding");
    }
    const workload = JSON.stringify([binding.tenant_id, binding.workload_id]);
    if (clients.has(binding.client_id) || workloads.has(workload)) {
      throw new Error("Duplicate client or tenant/workload binding");
    }
    clients.add(binding.client_id);
    workloads.add(workload);
    return {
      client_id: binding.client_id,
      tenant_id: binding.tenant_id,
      workload_id: binding.workload_id,
      department_id: binding.department_id,
    };
  });

  const source = fs.readFileSync(path.join(__dirname, "credentials-exchange.js"), "utf8");
  const marker = "const reviewedDeployment = null;";
  if (source.split(marker).length !== 2) throw new Error("Invalid Action template");
  const deployment = JSON.stringify({ audience, namespace, bindings: normalized });
  return source.replace(marker, () => "const reviewedDeployment = " + deployment + ";");
}

module.exports = { render };
if (require.main === module) {
  // Only non-secret identifiers and reviewed registry mappings; never client secrets.
  process.stdout.write(render(
    process.env.PACA_API_AUDIENCE,
    process.env.PACA_CLAIM_NAMESPACE,
    JSON.parse(process.env.PACA_REVIEWED_CLIENT_BINDINGS || "null")
  ));
}
