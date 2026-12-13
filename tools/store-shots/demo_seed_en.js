(async () => {
  const inv = window.__TAURI_INTERNALS__.invoke;
  const folder = (name, parentId = null) => inv("save_folder", { input: { id: null, name, parentId } });
  const entry = (name, parentId, user, pw, extra = [], rules = [], notes = null) =>
    inv("save_entry", { input: { id: null, name, parentId, template: "generic",
      fields: [{ key: "username", value: user }, ...extra.map(([key, value]) => ({ key, value }))],
      notes, secretPolicy: "store", secrets: { password: pw }, removedSecrets: [], windowRules: rules, autoType: "standard" } });
  const work = await folder("Work");
  await entry("Jira", work, "d.kara@company.example", "Xk7!mP2#qL9v", [["url", "https://jira.company.example"]], [{ process: "msedge.exe", title: "Jira*" }]);
  await entry("Company VPN", work, "dkara", "Rt4$wN8@zB1c", [], [], "Open the authenticator app before connecting.");
  await entry("Remote Desktop – File server", work, "dkara@company.local", "Hy6^dF3*vM5s");
  await entry("Work email", work, "d.kara@company.example", "Pq2&jS9!kD4w");
  const servers = await folder("Servers");
  await entry("Web server (SSH)", servers, "deploy", "Bv8#cX1$nM6p", [["host", "web01.company.example"]]);
  await entry("Database – Production", servers, "app_ro", "Zm3@gH7^tR2y", [["host", "db01.company.example"]]);
  await entry("Backup console", servers, "admin", "Wc5!pL8&qN3x");
  const own = await folder("Personal");
  await entry("GitHub", own, "dkara", "Lt9*eW2!sP7h", [["url", "https://github.com"]]);
  await entry("Email", own, "d.kara@example.com", "Gj4^rT8@xC1n");
  await entry("Home router", own, "admin", "Fs1$yK6#mV9b");
  return "ok";
})()
