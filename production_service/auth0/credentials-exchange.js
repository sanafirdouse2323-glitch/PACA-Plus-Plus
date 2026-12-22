// Auth0 credentials-exchange Action for the PACA resource server.
// PACA_API_AUDIENCE is a non-secret Action configuration value. The claim
// namespace remains a secret. No request-body field is an identity authority.
const validId = (value, max) =>
  typeof value === "string" && value.length <= max &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]*$/.test(value);

const validHttpsIdentifier = value =>
  typeof value === "string" && value.length <= 512 &&
  value === value.trim() && /^https:\/\/[^\s?#]+$/.test(value);

exports.onExecuteCredentialsExchange = async (event, api) => {
  // The Credentials Exchange trigger is tenant-wide. Scope the Action to the
  // target resource server before validating PACA-specific secrets, otherwise
  // a PACA configuration error could deny OPA or unrelated M2M token grants.
  const resourceIdentifier = event.resource_server?.identifier;
  if (typeof resourceIdentifier !== "string" || !resourceIdentifier) return;

  // Audience is not secret; store it in the Action's Configuration section.
  // If it is absent/invalid, emit no PACA claims. The PACA API requires tenant
  // and token-use claims, so its gateway rejects such a token; other audiences
  // remain unaffected.
  const audience = event.configuration?.PACA_API_AUDIENCE;
  if (!validHttpsIdentifier(audience) || resourceIdentifier !== audience) return;

  const namespace = event.secrets?.PACA_CLAIM_NAMESPACE;
  const deny = () => api.access.deny("invalid_request", "PACA workload identity is not authorized.");
  if (!validHttpsIdentifier(namespace) || namespace.endsWith("/")) {
    deny();
    return;
  }

  const client = event.client;
  const metadata = client?.metadata;
  if (!validId(client?.client_id, 256) || client.is_first_party !== true ||
      metadata?.paca_enabled !== "true" ||
      !validId(metadata.paca_tenant_id, 64) ||
      !validId(metadata.paca_workload_id, 256) ||
      !validId(metadata.paca_department_id, 128)) {
    deny();
    return;
  }
  api.accessToken.setCustomClaim(namespace + "/tenant_id", metadata.paca_tenant_id);
  api.accessToken.setCustomClaim(namespace + "/workload_id", metadata.paca_workload_id);
  api.accessToken.setCustomClaim(namespace + "/department_id", metadata.paca_department_id);
  api.accessToken.setCustomClaim(namespace + "/token_use", "access");
  // Keep M2M distinct from human administrative identities. Client grants and
  // the gateway's independently reviewed workload registry remain mandatory.
  api.accessToken.setCustomClaim(namespace + "/roles", ["user"]);
  api.accessToken.setCustomClaim(namespace + "/tools", []);
};
