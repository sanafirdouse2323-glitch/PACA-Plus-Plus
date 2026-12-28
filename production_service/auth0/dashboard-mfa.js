// Post Login only. Bind the public application ID at build time so a missing
// shared tenant setting cannot disable other applications or select all clients.
const dashboardClient = "__PACA_DASHBOARD_CLIENT_ID__";

exports.onExecutePostLogin = async (event, api) => {
  if (event.client?.client_id !== dashboardClient) return;
  api.multifactor.enable("any", { allowRememberBrowser: false });
};
