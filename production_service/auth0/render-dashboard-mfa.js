"use strict";
const fs = require("node:fs");
const path = require("node:path");

function render(client) {
  const marker = "__PACA_DASHBOARD_CLIENT_ID__";
  if (typeof client !== "string" || !/^[A-Za-z0-9_-]{8,128}$/.test(client) ||
      client === marker || client.trim() !== client) {
    throw new Error("Expected the verified public dashboard client ID");
  }
  const source = fs.readFileSync(path.join(__dirname, "dashboard-mfa.js"), "utf8");
  if (source.split(marker).length !== 2) throw new Error("Invalid Action template");
  return source.replace(marker, client);
}

module.exports = { render };
if (require.main === module) process.stdout.write(render(process.env.PACA_DASHBOARD_CLIENT_ID));
