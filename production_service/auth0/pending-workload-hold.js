// PACA++ temporary hold while no workload binding is independently approved.
// Machine credentials only. Do not issue synthetic identity claims.
exports.onExecuteCredentialsExchange = async (event, api) => {
  if (event.resource_server?.identifier !== "https://paca-plus-plus-prototype/api") return;
  api.access.deny("invalid_request", "PACA workload identity is not authorized.");
};
