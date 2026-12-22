// Auth0 credentials-exchange Action for the PACA resource server.
// Configure the two Action secrets before binding this version to the trigger.
// No request-body field is an authority for tenant or workload membership.
const validId = (value, max) =>
  typeof value === "string" && value.length <= max &&
  /^[A-Za-z0-9][A-Za-z0-9_.:-]*$/.test(value);

exports.onExecuteCredentialsExchange = async (event, api) => {
  const audience = event.secrets?.PACA_API_AUDIENCE;
  const namespace = event.secrets?.PACA_CLAIM_NAMESPACE;
  const deny = () => api.access.deny("invalid_request", "PACA workload identity is not authorized.");
  if (typeof audience !== "string" || !audience.startsWith("https://") ||
      typeof namespace !== "string" || !namespace.startsWith("https://") ||
      namespace.endsWith("/")) {
    deny();
    return;
  }
  // Do not attach PACA workload identity to OPA or other resource servers.
  if (event.resource_server?.identifier !== audience) return;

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
