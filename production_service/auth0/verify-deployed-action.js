"use strict";
// Compare an operator-supplied export as bytes. Never import or execute the export.
const fs = require("node:fs");
const { render } = require("./render-credentials-exchange.js");

function compare(source, configuration) {
  const { audience, namespace, bindings } = configuration;
  const expected = Buffer.from(render(audience, namespace, bindings), "utf8");
  if (!Buffer.isBuffer(source) || source.length === 0) throw new Error("Missing source");
  return source.equals(expected);
}

function main() {
  try {
    if (process.argv.length !== 3) throw new Error("Expected one export");
    const source = fs.readFileSync(process.argv[2]);
    const match = compare(source, {
      audience: process.env.PACA_API_AUDIENCE,
      namespace: process.env.PACA_CLAIM_NAMESPACE,
      bindings: JSON.parse(process.env.PACA_REVIEWED_CLIENT_BINDINGS || "null"),
    });
    console.log(JSON.stringify({ exact_source_match: match, attention_required: !match }));
    return match ? 0 : 1;
  } catch {
    // Parsing errors can contain reviewed identity values. Do not echo them.
    console.log('{"error":"invalid_review_input","attention_required":true}');
    return 2;
  }
}
module.exports = { compare };
if (require.main === module) process.exitCode = main();
